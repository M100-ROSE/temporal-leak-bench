use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use tlb_core::Interval;
use tlb_detect::verify_feature_availability;
use tlb_lineage::Lineage;
use tlb_manifest::{CmpPolicy, DecisionDecl, PipelineManifest};
use wasmtime::{
    Caller, Config, Engine, ExternType, Instance, Linker, Module, Store, StoreLimits,
    StoreLimitsBuilder, Val, ValType,
};

/// Default exported entry point executed for each decision.
pub const DEFAULT_FUNCTION: &str = "decide";

/// Sentinel returned by the canonical `read(i32) -> i64` host function when an
/// access is refused (Unavailable, Undeclared or invalid index).
pub const READ_REFUSED: i64 = i64::MIN;

/// Maximum fuel (roughly, instructions) available to a single decision execution.
pub const FUEL_LIMIT: u64 = 1_000_000;

/// Maximum linear memory (in bytes) a module instance may request or grow to.
pub const MEMORY_LIMIT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of elements a module instance's tables may hold or grow to.
pub const TABLE_ELEMENT_LIMIT: usize = 10_000;

/// Maximum number of linear memories a module instance may define.
pub const MEMORY_COUNT_LIMIT: usize = 4;

/// Maximum number of tables a module instance may define.
pub const TABLE_COUNT_LIMIT: usize = 4;

/// Maximum number of module instances that may exist in a single store.
pub const INSTANCE_COUNT_LIMIT: usize = 4;

/// Error raised while loading or executing a sandboxed module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    Load(String),
    Execution(String),
}

impl SandboxError {
    pub fn exit_code(&self) -> i32 {
        1
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SandboxError::Load(msg) => write!(f, "sandbox load error: {}", msg),
            SandboxError::Execution(msg) => write!(f, "sandbox execution error: {}", msg),
        }
    }
}

impl std::error::Error for SandboxError {}

/// Classification of a `read(index)` call performed by a sandboxed module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessStatus {
    Allowed,
    Unavailable,
    Undeclared,
}

/// Host execution mode.
///
/// `Audit` is the certifying mode: unavailable sources are always refused.
/// `TestExposeFuture` exposes declared values of unavailable sources so tests
/// can exercise the module against future data, but it is never certifiable:
/// reports in this mode always fail (`certifiable == false`, `passed() == false`
/// and `exit_code() == 2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    Audit,
    TestExposeFuture,
}

impl Default for SandboxMode {
    fn default() -> Self {
        SandboxMode::Audit
    }
}

/// Record of one `read(index)` host call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessRecord {
    pub index: i32,
    pub source_id: Option<String>,
    pub status: AccessStatus,
}

/// Result of executing the module for one decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionOutcome {
    pub decision_id: String,
    pub value: i32,
    pub accesses: Vec<AccessRecord>,
}

/// Aggregated result of auditing a manifest with a sandboxed module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxReport {
    pub decisions: Vec<DecisionOutcome>,
    pub mode: SandboxMode,
    pub certifiable: bool,
}

impl SandboxReport {
    pub fn has_leaks(&self) -> bool {
        self.decisions
            .iter()
            .any(|d| d.accesses.iter().any(|a| a.status != AccessStatus::Allowed))
    }

    pub fn exit_code(&self) -> i32 {
        if self.has_leaks() || !self.certifiable {
            2
        } else {
            0
        }
    }

    pub fn passed(&self) -> bool {
        self.certifiable && !self.has_leaks()
    }

    pub fn total_accesses(&self) -> usize {
        self.decisions.iter().map(|d| d.accesses.len()).sum()
    }
}

struct HostState {
    sources: Vec<String>,
    values: Vec<Option<i32>>,
    features: HashSet<String>,
    decision_time: i128,
    feature_cutoff: Option<i128>,
    policy: CmpPolicy,
    intervals: Arc<HashMap<String, Interval>>,
    accesses: Vec<AccessRecord>,
    missing_value_source: Option<String>,
    mode: SandboxMode,
    limits: StoreLimits,
}

fn classify_access(state: &HostState, index: i32) -> (Option<String>, AccessStatus) {
    let Ok(idx) = usize::try_from(index) else {
        return (None, AccessStatus::Undeclared);
    };
    let Some(source_id) = state.sources.get(idx) else {
        return (None, AccessStatus::Undeclared);
    };
    let status = if !state.features.contains(source_id.as_str()) {
        AccessStatus::Undeclared
    } else if verify_feature_availability(
        &state.intervals,
        source_id,
        state.decision_time,
        state.feature_cutoff,
        state.policy,
    ) {
        AccessStatus::Allowed
    } else {
        AccessStatus::Unavailable
    };
    (Some(source_id.clone()), status)
}

fn record_access(state: &mut HostState, index: i32) -> AccessStatus {
    let (source_id, status) = classify_access(state, index);
    state.accesses.push(AccessRecord {
        index,
        source_id,
        status,
    });
    status
}

fn host_read_i64(mut caller: Caller<'_, HostState>, index: i32) -> i64 {
    let state = caller.data_mut();
    let status = record_access(state, index);
    let idx = usize::try_from(index).ok();
    match status {
        AccessStatus::Allowed => match idx.and_then(|idx| state.values.get(idx).copied().flatten())
        {
            Some(value) => value as i64,
            None => {
                if state.missing_value_source.is_none() {
                    state.missing_value_source =
                        idx.and_then(|idx| state.sources.get(idx).cloned());
                }
                READ_REFUSED
            }
        },
        AccessStatus::Unavailable if state.mode == SandboxMode::TestExposeFuture => idx
            .and_then(|idx| state.values.get(idx).copied().flatten())
            .map(|value| value as i64)
            .unwrap_or(READ_REFUSED),
        _ => READ_REFUSED,
    }
}

fn host_read_i32_legacy(mut caller: Caller<'_, HostState>, index: i32) -> i32 {
    let state = caller.data_mut();
    let status = record_access(state, index);
    if status == AccessStatus::Allowed {
        1
    } else {
        0
    }
}

/// Host import signature contract selected from the module's `read` import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadContract {
    /// Canonical contract: `read(i32) -> i64`, returns the source value or
    /// `READ_REFUSED`.
    I64,
    /// Legacy contract: `read(i32) -> i32`, returns 1 (allowed) or 0 (refused).
    I32Legacy,
}

#[derive(Debug)]
struct CompiledModule {
    engine: Engine,
    module: Module,
    import_module: Option<String>,
    read_contract: ReadContract,
}

/// Handle to a compiled WASM module whose imports were validated.
#[derive(Clone, Debug)]
pub struct SandboxModule {
    inner: Arc<CompiledModule>,
}

impl SandboxModule {
    pub fn audit_manifest(
        &self,
        manifest: &PipelineManifest,
    ) -> Result<SandboxReport, SandboxError> {
        self.audit_manifest_with_function(manifest, DEFAULT_FUNCTION)
    }

    pub fn audit_manifest_with_function(
        &self,
        manifest: &PipelineManifest,
        function: &str,
    ) -> Result<SandboxReport, SandboxError> {
        self.audit_manifest_with_function_and_mode(manifest, function, SandboxMode::Audit)
    }

    pub fn audit_manifest_with_mode(
        &self,
        manifest: &PipelineManifest,
        mode: SandboxMode,
    ) -> Result<SandboxReport, SandboxError> {
        self.audit_manifest_with_function_and_mode(manifest, DEFAULT_FUNCTION, mode)
    }

    pub fn audit_manifest_with_function_and_mode(
        &self,
        manifest: &PipelineManifest,
        function: &str,
        mode: SandboxMode,
    ) -> Result<SandboxReport, SandboxError> {
        let compiled = &self.inner;
        // Validate the exported entry point before running any decision so a
        // manifest with zero decisions still fails closed on a bad module.
        validate_entry_point(&compiled.module, function)?;
        // Compute lineage intervals once for the whole manifest.
        let intervals = Arc::new(Lineage::compute_intervals(manifest));

        let mut linker: Linker<HostState> = Linker::new(&compiled.engine);
        if let Some(module_name) = &compiled.import_module {
            let register: Result<_, _> = match compiled.read_contract {
                ReadContract::I64 => linker.func_wrap(module_name.as_str(), "read", host_read_i64),
                ReadContract::I32Legacy => {
                    linker.func_wrap(module_name.as_str(), "read", host_read_i32_legacy)
                }
            };
            register.map_err(|e| {
                SandboxError::Load(format!("failed to register host import 'read': {e}"))
            })?;
        }

        let mut decisions = Vec::with_capacity(manifest.decisions.len());
        for decision in &manifest.decisions {
            let outcome = execute_decision(
                compiled,
                &linker,
                manifest,
                decision,
                &intervals,
                function,
                mode,
            )?;
            decisions.push(outcome);
        }

        Ok(SandboxReport {
            decisions,
            mode,
            certifiable: mode == SandboxMode::Audit,
        })
    }
}

/// Sources declared for a decision, following operator inputs transitively.
/// Any operator kind is traversed, and cycles are handled with `visited`.
/// Unknown ids and model ids are ignored.
fn declared_sources(manifest: &PipelineManifest, decision: &DecisionDecl) -> HashSet<String> {
    let source_ids: HashSet<&str> = manifest.sources.iter().map(|s| s.id.as_str()).collect();
    let operators: HashMap<&str, &tlb_manifest::OperatorDecl> = manifest
        .operators
        .iter()
        .map(|o| (o.id.as_str(), o))
        .collect();

    let mut declared = HashSet::new();
    let mut visited: HashSet<&str> = HashSet::new();
    let mut stack: Vec<&str> = decision.features.iter().map(|s| s.as_str()).collect();
    while let Some(id) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        if source_ids.contains(id) {
            declared.insert(id.to_string());
            continue;
        }
        if let Some(op) = operators.get(id) {
            for input in &op.inputs {
                stack.push(input.as_str());
            }
        }
    }
    declared
}

fn execute_decision(
    compiled: &CompiledModule,
    linker: &Linker<HostState>,
    manifest: &PipelineManifest,
    decision: &DecisionDecl,
    intervals: &Arc<HashMap<String, Interval>>,
    function: &str,
    mode: SandboxMode,
) -> Result<DecisionOutcome, SandboxError> {
    let source_ids: Vec<String> = manifest.sources.iter().map(|s| s.id.clone()).collect();
    let source_values: Vec<Option<i32>> = manifest.sources.iter().map(|s| s.value).collect();
    // Fresh store/instance per decision: no global state survives across decisions.
    let limits = StoreLimitsBuilder::new()
        .memory_size(MEMORY_LIMIT_BYTES)
        .table_elements(TABLE_ELEMENT_LIMIT)
        .tables(TABLE_COUNT_LIMIT)
        .memories(MEMORY_COUNT_LIMIT)
        .instances(INSTANCE_COUNT_LIMIT)
        .build();
    let state = HostState {
        sources: source_ids,
        values: source_values,
        features: declared_sources(manifest, decision),
        decision_time: decision.time.0,
        feature_cutoff: decision.feature_cutoff.map(|c| c.0),
        policy: manifest.task.comparison,
        intervals: Arc::clone(intervals),
        accesses: Vec::new(),
        missing_value_source: None,
        mode,
        limits,
    };
    let mut store = Store::new(&compiled.engine, state);
    store.set_fuel(FUEL_LIMIT).map_err(|e| {
        SandboxError::Execution(format!(
            "failed to set fuel for decision '{}': {e}",
            decision.id
        ))
    })?;
    store.limiter(|state| &mut state.limits);

    let instance: Instance = linker
        .instantiate(&mut store, &compiled.module)
        .map_err(|e| {
            SandboxError::Execution(format!(
                "failed to instantiate module for decision '{}': {e}",
                decision.id
            ))
        })?;

    let func = instance.get_func(&mut store, function).ok_or_else(|| {
        SandboxError::Execution(format!("exported function '{}' not found", function))
    })?;
    let result_count = func.ty(&store).results().len();

    let value = if result_count == 0 {
        func.call(&mut store, &[], &mut []).map_err(|e| {
            SandboxError::Execution(format!(
                "execution of '{function}' failed for decision '{}': {e}",
                decision.id
            ))
        })?;
        0
    } else {
        let mut out = [Val::I32(0)];
        func.call(&mut store, &[], &mut out).map_err(|e| {
            SandboxError::Execution(format!(
                "execution of '{function}' failed for decision '{}': {e}",
                decision.id
            ))
        })?;
        match out[0] {
            Val::I32(v) => v,
            other => {
                return Err(SandboxError::Execution(format!(
                    "unexpected return value from '{function}': {other:?}"
                )))
            }
        }
    };

    if let Some(source_id) = store.data().missing_value_source.clone() {
        return Err(SandboxError::Execution(format!(
            "source '{}' has no declared value for decision '{}'",
            source_id, decision.id
        )));
    }

    let accesses = store.data().accesses.clone();
    Ok(DecisionOutcome {
        decision_id: decision.id.clone(),
        value,
        accesses,
    })
}

fn validate_entry_point(module: &Module, function: &str) -> Result<(), SandboxError> {
    match module.get_export(function) {
        None => Err(SandboxError::Execution(format!(
            "exported function '{}' not found",
            function
        ))),
        Some(ExternType::Func(func_ty)) => {
            let params: Vec<ValType> = func_ty.params().collect();
            let results: Vec<ValType> = func_ty.results().collect();
            if !params.is_empty()
                || results.len() > 1
                || results.iter().any(|t| !matches!(t, ValType::I32))
            {
                return Err(SandboxError::Execution(format!(
                    "exported function '{}' must take no parameters and return nothing or i32",
                    function
                )));
            }
            Ok(())
        }
        Some(other) => Err(SandboxError::Execution(format!(
            "exported symbol '{}' is not a function (found {:?})",
            function, other
        ))),
    }
}

fn validate_imports(module: &Module) -> Result<Option<(String, ReadContract)>, SandboxError> {
    let imports: Vec<_> = module.imports().collect();
    if imports.is_empty() {
        return Ok(None);
    }
    if imports.len() > 1 {
        return Err(SandboxError::Load(format!(
            "module may import at most the single host function 'read(i32) -> i64' (or legacy 'read(i32) -> i32'), found {} imports",
            imports.len()
        )));
    }
    let import = &imports[0];
    if import.name() != "read" {
        return Err(SandboxError::Load(format!(
            "unsupported import '{}::{}': only 'read(i32) -> i64' (or legacy 'read(i32) -> i32') is allowed",
            import.module(),
            import.name()
        )));
    }
    match import.ty() {
        ExternType::Func(func_ty) => {
            let params: Vec<ValType> = func_ty.params().collect();
            let results: Vec<ValType> = func_ty.results().collect();
            if params.len() == 1 && matches!(params.first(), Some(ValType::I32)) && results.len() == 1
            {
                match results.first() {
                    Some(ValType::I64) => {
                        return Ok(Some((import.module().to_string(), ReadContract::I64)))
                    }
                    Some(ValType::I32) => {
                        return Ok(Some((import.module().to_string(), ReadContract::I32Legacy)))
                    }
                    _ => {}
                }
            }
            Err(SandboxError::Load(format!(
                "unsupported import '{}::read': expected signature (i32) -> i64 or legacy (i32) -> i32",
                import.module()
            )))
        }
        other => Err(SandboxError::Load(format!(
            "unsupported import '{}::{}' of non-function type {:?}: only 'read(i32) -> i64' (or legacy 'read(i32) -> i32') is allowed",
            import.module(),
            import.name(),
            other
        ))),
    }
}

pub struct Sandbox {
    engine: Engine,
}

impl Sandbox {
    pub fn new() -> Self {
        let mut config = Config::new();
        config.consume_fuel(true);
        let engine = Engine::new(&config).expect("failed to initialize wasmtime engine");
        Self { engine }
    }

    pub fn execute<F>(&self, f: F) -> Result<String, String>
    where
        F: FnOnce() -> Result<String, String>,
    {
        f()
    }

    pub fn load_module(&self, wasm: impl AsRef<[u8]>) -> Result<SandboxModule, SandboxError> {
        let module = Module::new(&self.engine, wasm)
            .map_err(|e| SandboxError::Load(format!("failed to compile module: {e}")))?;
        let (import_module, read_contract) = match validate_imports(&module)? {
            Some((module_name, contract)) => (Some(module_name), contract),
            None => (None, ReadContract::I64),
        };
        Ok(SandboxModule {
            inner: Arc::new(CompiledModule {
                engine: self.engine.clone(),
                module,
                import_module,
                read_contract,
            }),
        })
    }

    pub fn audit_manifest(
        &self,
        manifest: &PipelineManifest,
        wasm: impl AsRef<[u8]>,
    ) -> Result<SandboxReport, SandboxError> {
        self.load_module(wasm)?.audit_manifest(manifest)
    }

    pub fn audit_manifest_with_function(
        &self,
        manifest: &PipelineManifest,
        wasm: impl AsRef<[u8]>,
        function: &str,
    ) -> Result<SandboxReport, SandboxError> {
        self.load_module(wasm)?
            .audit_manifest_with_function(manifest, function)
    }

    pub fn audit_manifest_with_mode(
        &self,
        manifest: &PipelineManifest,
        wasm: impl AsRef<[u8]>,
        mode: SandboxMode,
    ) -> Result<SandboxReport, SandboxError> {
        self.load_module(wasm)?
            .audit_manifest_with_mode(manifest, mode)
    }

    pub fn audit_manifest_with_function_and_mode(
        &self,
        manifest: &PipelineManifest,
        wasm: impl AsRef<[u8]>,
        function: &str,
        mode: SandboxMode,
    ) -> Result<SandboxReport, SandboxError> {
        self.load_module(wasm)?
            .audit_manifest_with_function_and_mode(manifest, function, mode)
    }
}

impl Default for Sandbox {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tlb_core::Stamp;
    use tlb_manifest::{
        Availability, CmpPolicy, DecisionDecl, PipelineManifest, Preset, SourceDecl, TaskProfile,
    };

    fn assert_default<T: Default>() {}
    fn default_instance<T: Default>() -> T {
        T::default()
    }

    #[test]
    fn new_creates_sandbox() {
        let sandbox = Sandbox::new();
        assert_eq!(
            sandbox.execute(|| Ok("valor".to_string())),
            Ok("valor".into())
        );
    }

    #[test]
    fn implements_default() {
        assert_default::<Sandbox>();
        let sandbox = default_instance::<Sandbox>();
        assert_eq!(
            sandbox.execute(|| Ok("valor".to_string())),
            Ok("valor".into())
        );
    }

    #[test]
    fn execute_returns_closure_value() {
        let sandbox = Sandbox::new();
        let result = sandbox.execute(|| Ok("valor".to_string()));
        assert_eq!(result, Ok("valor".to_string()));
    }

    #[test]
    fn execute_propagates_closure_error() {
        let sandbox = Sandbox::new();
        let result = sandbox.execute(|| Err("falha".to_string()));
        assert_eq!(result, Err("falha".to_string()));
    }

    // --- Helpers for F3 tests ---

    fn make_manifest(
        sources: Vec<(&str, Option<i128>, Option<i128>)>,
        decisions: Vec<(&str, i128, Option<i128>, Vec<&str>)>,
        policy: CmpPolicy,
    ) -> PipelineManifest {
        PipelineManifest {
            schema_version: 1,
            task: TaskProfile {
                preset: Preset::HistoricalReplay,
                comparison: policy,
            },
            sources: sources
                .into_iter()
                .map(|(id, earliest, latest)| SourceDecl {
                    id: id.to_string(),
                    role: None,
                    value: None,
                    availability: Availability {
                        earliest: earliest.map(Stamp::new),
                        latest: latest.map(Stamp::new),
                    },
                })
                .collect(),
            operators: vec![],
            models: vec![],
            decisions: decisions
                .into_iter()
                .map(|(id, time, cutoff, features)| DecisionDecl {
                    id: id.to_string(),
                    time: Stamp::new(time),
                    feature_cutoff: cutoff.map(Stamp::new),
                    features: features.into_iter().map(String::from).collect(),
                    model: None,
                })
                .collect(),
            vintages: None,
            protocol_log: None,
            order_by: None,
            label_availability: None,
        }
    }

    fn read_index_wasm(index: i32) -> String {
        format!(
            r#"(module
                (import "env" "read" (func $read (param i32) (result i32)))
                (func (export "decide") (result i32)
                    (call $read (i32.const {index}))))"#
        )
    }

    fn read_i64_index_wasm(index: i32) -> String {
        format!(
            r#"(module
                (import "env" "read" (func $read (param i32) (result i64)))
                (func (export "decide") (result i32)
                    (i32.wrap_i64 (call $read (i32.const {index})))))"#
        )
    }

    fn single_source_manifest(
        earliest: Option<i128>,
        latest: Option<i128>,
        time: i128,
        cutoff: Option<i128>,
        policy: CmpPolicy,
    ) -> PipelineManifest {
        make_manifest(
            vec![("src1", earliest, latest)],
            vec![("dec1", time, cutoff, vec!["src1"])],
            policy,
        )
    }

    #[test]
    fn fails_read_of_future_source() {
        let sandbox = Sandbox::new();
        let manifest =
            single_source_manifest(Some(0), Some(200), 100, Some(100), CmpPolicy::Strict);
        let report = sandbox
            .audit_manifest(&manifest, read_index_wasm(0))
            .expect("module should run");
        assert_eq!(report.exit_code(), 2);
        assert!(report.has_leaks());
        assert!(!report.passed());
        let outcome = &report.decisions[0];
        assert_eq!(outcome.decision_id, "dec1");
        assert_eq!(outcome.value, 0);
        assert_eq!(outcome.accesses.len(), 1);
        assert_eq!(outcome.accesses[0].index, 0);
        assert_eq!(outcome.accesses[0].source_id.as_deref(), Some("src1"));
        assert_eq!(outcome.accesses[0].status, AccessStatus::Unavailable);
    }

    #[test]
    fn fails_read_of_undeclared_source() {
        let sandbox = Sandbox::new();
        let manifest = make_manifest(
            vec![("src1", Some(0), Some(50)), ("src2", Some(0), Some(50))],
            vec![("dec1", 100, Some(100), vec!["src1"])],
            CmpPolicy::Strict,
        );
        let report = sandbox
            .audit_manifest(&manifest, read_index_wasm(1))
            .expect("module should run");
        assert_eq!(report.exit_code(), 2);
        assert!(report.has_leaks());
        let outcome = &report.decisions[0];
        assert_eq!(outcome.value, 0);
        assert_eq!(outcome.accesses.len(), 1);
        assert_eq!(outcome.accesses[0].source_id.as_deref(), Some("src2"));
        assert_eq!(outcome.accesses[0].status, AccessStatus::Undeclared);
    }

    #[test]
    fn fails_read_of_source_without_availability() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(None, None, 100, Some(100), CmpPolicy::Strict);
        let report = sandbox
            .audit_manifest(&manifest, read_index_wasm(0))
            .expect("module should run");
        assert_eq!(report.exit_code(), 2);
        assert!(report.has_leaks());
        let outcome = &report.decisions[0];
        assert_eq!(outcome.value, 0);
        assert_eq!(outcome.accesses.len(), 1);
        assert_eq!(outcome.accesses[0].source_id.as_deref(), Some("src1"));
        assert_eq!(outcome.accesses[0].status, AccessStatus::Unavailable);
    }

    #[test]
    fn ignored_refusal_still_records_leak_and_module_returns_normally() {
        let sandbox = Sandbox::new();
        let manifest =
            single_source_manifest(Some(0), Some(200), 100, Some(100), CmpPolicy::Strict);
        let wasm = r#"(module
            (import "env" "read" (func $read (param i32) (result i32)))
            (func (export "decide") (result i32)
                (drop (call $read (i32.const 0)))
                (i32.const 7)))"#;
        let report = sandbox
            .audit_manifest(&manifest, wasm)
            .expect("module should run");
        assert_eq!(report.exit_code(), 2);
        assert!(report.has_leaks());
        let outcome = &report.decisions[0];
        assert_eq!(outcome.value, 7);
        assert_eq!(outcome.accesses.len(), 1);
        assert_eq!(outcome.accesses[0].status, AccessStatus::Unavailable);
    }

    #[test]
    fn clock_import_is_rejected_at_load() {
        let sandbox = Sandbox::new();
        let wasm = r#"(module
            (import "env" "clock" (func $clock (result i64)))
            (func (export "decide") (result i32) (i32.const 0)))"#;
        let err = sandbox
            .load_module(wasm)
            .expect_err("clock import must fail");
        assert!(matches!(err, SandboxError::Load(_)), "got {:?}", err);
        assert_eq!(err.exit_code(), 1);

        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);
        let err = sandbox
            .audit_manifest(&manifest, wasm)
            .expect_err("clock import must fail");
        assert!(matches!(err, SandboxError::Load(_)));
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn non_function_import_is_rejected_at_load() {
        let sandbox = Sandbox::new();
        let wasm = r#"(module
            (import "env" "clock" (global $clock i64))
            (func (export "decide") (result i32) (i32.const 0)))"#;
        let err = sandbox
            .load_module(wasm)
            .expect_err("global import must fail");
        assert!(matches!(err, SandboxError::Load(_)), "got {:?}", err);
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn wrong_read_signature_is_rejected_at_load() {
        let sandbox = Sandbox::new();
        let wasm = r#"(module
            (import "env" "read" (func $read (param i32 i32) (result i32)))
            (func (export "decide") (result i32) (i32.const 0)))"#;
        let err = sandbox
            .load_module(wasm)
            .expect_err("bad signature must fail");
        assert!(matches!(err, SandboxError::Load(_)), "got {:?}", err);
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn multiple_imports_are_rejected_at_load() {
        let sandbox = Sandbox::new();
        let wasm = r#"(module
            (import "env" "read" (func $read (param i32) (result i32)))
            (import "env" "read2" (func $read2 (param i32) (result i32)))
            (func (export "decide") (result i32) (i32.const 0)))"#;
        let err = sandbox
            .load_module(wasm)
            .expect_err("two imports must fail");
        assert!(matches!(err, SandboxError::Load(_)), "got {:?}", err);
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn infinite_loop_is_stopped_by_fuel() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);
        let wasm = r#"(module
            (func (export "decide") (result i32)
                (loop $l (br $l))
                (i32.const 0)))"#;
        let err = sandbox
            .audit_manifest(&manifest, wasm)
            .expect_err("infinite loop must fail");
        assert!(matches!(err, SandboxError::Execution(_)), "got {:?}", err);
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn read_of_available_source_passes() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);
        let report = sandbox
            .audit_manifest(&manifest, read_index_wasm(0))
            .expect("module should run");
        assert_eq!(report.exit_code(), 0);
        assert!(!report.has_leaks());
        assert!(report.passed());
        let outcome = &report.decisions[0];
        assert_eq!(outcome.value, 1);
        assert_eq!(outcome.accesses.len(), 1);
        assert_eq!(outcome.accesses[0].status, AccessStatus::Allowed);
        assert_eq!(outcome.accesses[0].source_id.as_deref(), Some("src1"));
    }

    #[test]
    fn repeated_audit_is_deterministic() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);
        let wasm = read_index_wasm(0);
        let module = sandbox.load_module(&wasm).expect("valid module");
        let first = module.audit_manifest(&manifest).expect("first run");
        let second = module.audit_manifest(&manifest).expect("second run");
        assert_eq!(first, second);
        assert_eq!(first.decisions[0].value, 1);
        assert_eq!(second.decisions[0].value, 1);
        assert_eq!(first.decisions[0].accesses, second.decisions[0].accesses);
        assert_eq!(first.exit_code(), 0);
    }

    #[test]
    fn r0_execucao_identica_em_duas_rodadas() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);
        let wasm = read_index_wasm(0);
        let module = sandbox.load_module(&wasm).expect("valid module");
        let first = module.audit_manifest(&manifest).expect("first run");
        let second = module.audit_manifest(&manifest).expect("second run");
        assert_eq!(
            first, second,
            "R0: duas rodadas idênticas divergiram - erro de experimento"
        );
        assert_eq!(first.decisions[0].value, 1);
        assert_eq!(second.decisions[0].value, 1);
        assert_eq!(first.decisions[0].accesses, second.decisions[0].accesses);
        assert_eq!(first.exit_code(), 0);
        assert_eq!(second.exit_code(), 0);
    }

    #[test]
    fn r1_cada_acesso_indevido_tem_testemunha() {
        let sandbox = Sandbox::new();
        let manifest =
            single_source_manifest(Some(0), Some(200), 100, Some(100), CmpPolicy::Strict);
        let wasm = r#"(module
            (import "env" "read" (func $read (param i32) (result i32)))
            (func (export "decide") (result i32)
                (drop (call $read (i32.const 0)))
                (i32.const 7)))"#;
        let report = sandbox
            .audit_manifest(&manifest, wasm)
            .expect("module should run");
        assert_eq!(report.exit_code(), 2);
        assert!(report.has_leaks());
        assert_eq!(report.decisions.len(), 1);
        let outcome = &report.decisions[0];
        assert_eq!(outcome.accesses.len(), 1);
        assert_eq!(outcome.accesses[0].status, AccessStatus::Unavailable);
        assert!(outcome.accesses[0].source_id.is_some());
        assert_eq!(outcome.accesses[0].source_id.as_ref().unwrap(), "src1");
    }

    #[test]
    fn r2_alterar_fato_futuro_mantendo_passado_nao_altera_auditoria() {
        let sandbox = Sandbox::new();
        let build = |future_value: i32| {
            let mut manifest = make_manifest(
                vec![
                    ("past", Some(0), Some(50)),
                    ("future", Some(0), Some(200)),
                ],
                vec![("dec1", 100, Some(100), vec!["past", "future"])],
                CmpPolicy::Strict,
            );
            manifest.sources[0].value = Some(5);
            manifest.sources[1].value = Some(future_value);
            manifest
        };
        let wasm = read_i64_index_wasm(1);
        let report_a = sandbox
            .audit_manifest(&build(9), &wasm)
            .expect("audit with future value 9");
        let report_b = sandbox
            .audit_manifest(&build(99), &wasm)
            .expect("audit with future value 99");

        assert_eq!(
            report_a, report_b,
            "R2: alterar fato futuro mudou a auditoria"
        );
        assert_eq!(
            report_a.decisions[0].value, 0,
            "future value must stay refused in audit mode"
        );
        assert_eq!(
            report_a.decisions[0].accesses[0].status,
            AccessStatus::Unavailable
        );
        assert_eq!(report_a.exit_code(), 2);
    }

    #[test]
    fn r3_remover_fato_futuro_mantendo_passado_nao_altera_auditoria() {
        let sandbox = Sandbox::new();
        let build = |future_value: Option<i32>| {
            let mut manifest = make_manifest(
                vec![
                    ("past", Some(0), Some(50)),
                    ("future", Some(0), Some(200)),
                ],
                vec![("dec1", 100, Some(100), vec!["past", "future"])],
                CmpPolicy::Strict,
            );
            manifest.sources[0].value = Some(5);
            manifest.sources[1].value = future_value;
            manifest
        };
        let wasm = read_i64_index_wasm(1);
        let present = sandbox
            .audit_manifest(&build(Some(9)), &wasm)
            .expect("audit with future value");
        let removed = sandbox
            .audit_manifest(&build(None), &wasm)
            .expect("audit without future value must not fail");

        assert_eq!(
            present, removed,
            "R3: remover fato futuro mudou a auditoria"
        );
        assert_eq!(removed.decisions[0].value, 0);
        assert_eq!(
            removed.decisions[0].accesses[0].status,
            AccessStatus::Unavailable
        );
        assert_eq!(removed.exit_code(), 2);
    }

    #[test]
    fn r4_host_expoe_futuro_apenas_em_modo_de_teste_que_nunca_certifica() {
        let sandbox = Sandbox::new();
        let mut manifest =
            single_source_manifest(Some(0), Some(200), 100, Some(100), CmpPolicy::Strict);
        manifest.sources[0].value = Some(9);
        let wasm = read_i64_index_wasm(0);

        let audit = sandbox
            .audit_manifest_with_mode(&manifest, &wasm, SandboxMode::Audit)
            .expect("audit mode run");
        assert_eq!(audit.mode, SandboxMode::Audit);
        assert_eq!(
            audit.decisions[0].value, 0,
            "Audit must not expose future value"
        );
        assert_eq!(
            audit.decisions[0].accesses[0].status,
            AccessStatus::Unavailable
        );
        assert!(audit.certifiable);

        let test_mode = sandbox
            .audit_manifest_with_mode(&manifest, &wasm, SandboxMode::TestExposeFuture)
            .expect("test mode run");
        assert_eq!(test_mode.mode, SandboxMode::TestExposeFuture);
        assert_eq!(
            test_mode.decisions[0].value, 9,
            "test mode should expose future value"
        );
        assert_eq!(
            test_mode.decisions[0].accesses[0].status,
            AccessStatus::Unavailable
        );
        assert!(!test_mode.certifiable);
        assert!(!test_mode.passed());
        assert_eq!(test_mode.exit_code(), 2);

        let mut allowed_manifest = make_manifest(
            vec![("past", Some(0), Some(50))],
            vec![("dec1", 100, Some(100), vec!["past"])],
            CmpPolicy::Strict,
        );
        allowed_manifest.sources[0].value = Some(5);
        let allowed_wasm = read_i64_index_wasm(0);

        let allowed_audit = sandbox
            .audit_manifest(&allowed_manifest, &allowed_wasm)
            .expect("audit allowed run");
        assert!(allowed_audit.certifiable);
        assert!(allowed_audit.passed());
        assert_eq!(allowed_audit.exit_code(), 0);
        assert_eq!(allowed_audit.decisions[0].value, 5);

        let allowed_test = sandbox
            .audit_manifest_with_mode(
                &allowed_manifest,
                &allowed_wasm,
                SandboxMode::TestExposeFuture,
            )
            .expect("test mode allowed run");
        assert!(!allowed_test.has_leaks());
        assert!(!allowed_test.certifiable);
        assert!(!allowed_test.passed());
        assert_eq!(allowed_test.exit_code(), 2);
        assert_eq!(allowed_test.decisions[0].value, 5);
    }

    #[test]
    fn global_state_does_not_survive_between_decisions() {
        let sandbox = Sandbox::new();
        let manifest = make_manifest(
            vec![("src1", Some(0), Some(50))],
            vec![
                ("d1", 100, Some(100), vec!["src1"]),
                ("d2", 100, Some(100), vec!["src1"]),
            ],
            CmpPolicy::Strict,
        );
        let wasm = r#"(module
            (global $g (mut i32) (i32.const 0))
            (func (export "decide") (result i32)
                (global.set $g (i32.add (global.get $g) (i32.const 1)))
                (global.get $g)))"#;
        let report = sandbox
            .audit_manifest(&manifest, wasm)
            .expect("module should run");
        assert_eq!(report.decisions.len(), 2);
        assert_eq!(report.decisions[0].value, 1);
        assert_eq!(report.decisions[1].value, 1);
        assert!(report.decisions[0].accesses.is_empty());
        assert!(report.decisions[1].accesses.is_empty());
        assert_eq!(report.exit_code(), 0);
        assert!(!report.has_leaks());
    }

    #[test]
    fn weak_allows_latest_equal_to_decision_time_but_strict_rejects() {
        let sandbox = Sandbox::new();
        let source = || Some(100);
        let policy_manifest = |policy| {
            make_manifest(
                vec![("src1", Some(0), source())],
                vec![("dec1", 100, None, vec!["src1"])],
                policy,
            )
        };

        let weak_report = sandbox
            .audit_manifest(&policy_manifest(CmpPolicy::Weak), read_index_wasm(0))
            .expect("weak run");
        assert_eq!(weak_report.decisions[0].value, 1);
        assert_eq!(
            weak_report.decisions[0].accesses[0].status,
            AccessStatus::Allowed
        );
        assert_eq!(weak_report.exit_code(), 0);

        let strict_report = sandbox
            .audit_manifest(&policy_manifest(CmpPolicy::Strict), read_index_wasm(0))
            .expect("strict run");
        assert_eq!(strict_report.decisions[0].value, 0);
        assert_eq!(
            strict_report.decisions[0].accesses[0].status,
            AccessStatus::Unavailable
        );
        assert_eq!(strict_report.exit_code(), 2);
    }

    #[test]
    fn feature_cutoff_rejects_source_latest_after_cutoff() {
        let sandbox = Sandbox::new();
        // source latest=80 < decision time=100, but > cutoff=50 -> unavailable.
        let manifest = single_source_manifest(Some(0), Some(80), 100, Some(50), CmpPolicy::Strict);
        let report = sandbox
            .audit_manifest(&manifest, read_index_wasm(0))
            .expect("module should run");
        assert_eq!(report.decisions[0].value, 0);
        assert_eq!(
            report.decisions[0].accesses[0].status,
            AccessStatus::Unavailable
        );
        assert_eq!(report.exit_code(), 2);
        assert!(report.has_leaks());
    }

    #[test]
    fn invalid_read_indices_are_undeclared_leaks() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);
        for index in [-1, 99] {
            let report = sandbox
                .audit_manifest(&manifest, read_index_wasm(index))
                .expect("module should run");
            assert_eq!(report.exit_code(), 2, "index {} should leak", index);
            assert!(report.has_leaks());
            let access = &report.decisions[0].accesses[0];
            assert_eq!(access.index, index);
            assert_eq!(access.source_id, None);
            assert_eq!(access.status, AccessStatus::Undeclared);
            assert_eq!(report.decisions[0].value, 0);
        }
    }

    #[test]
    fn memory_grow_above_limit_returns_minus_one() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);
        let wasm = r#"(module
            (memory 1)
            (func (export "decide") (result i32)
                (memory.grow (i32.const 1000))))"#;
        let report = sandbox
            .audit_manifest(&manifest, wasm)
            .expect("module should run");
        assert_eq!(report.decisions[0].value, -1);
        assert_eq!(report.exit_code(), 0);
        assert!(report.decisions[0].accesses.is_empty());
    }

    #[test]
    fn known_limitation_baked_constant_from_future_data_is_not_detected() {
        let sandbox = Sandbox::new();
        // Declares a future feature, but the module never calls read().
        let manifest =
            single_source_manifest(Some(0), Some(200), 100, Some(100), CmpPolicy::Strict);
        let wasm = r#"(module
            (func (export "decide") (result i32)
                (i32.const 200)))"#;
        // Known limitation: a value computed from future data and baked into the module as a
        // constant is not detected because the sandbox only observes read() calls.
        let report = sandbox
            .audit_manifest(&manifest, wasm)
            .expect("module should run");
        assert_eq!(report.exit_code(), 0);
        assert!(!report.has_leaks());
        assert!(report.passed());
        assert_eq!(report.decisions[0].value, 200);
        assert!(report.decisions[0].accesses.is_empty());
    }

    #[test]
    fn function_without_return_value_yields_zero() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);
        let wasm = r#"(module (func (export "decide")))"#;
        let report = sandbox
            .audit_manifest(&manifest, wasm)
            .expect("module should run");
        assert_eq!(report.decisions[0].value, 0);
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn missing_exported_function_is_execution_error() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);
        let wasm = r#"(module (func (export "other") (result i32) (i32.const 1)))"#;
        let err = sandbox
            .audit_manifest(&manifest, wasm)
            .expect_err("missing export must fail");
        assert!(matches!(err, SandboxError::Execution(_)), "got {:?}", err);
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn custom_function_name_is_supported() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);
        let wasm = r#"(module
            (import "host" "read" (func $read (param i32) (result i32)))
            (func (export "run") (result i32)
                (call $read (i32.const 0))))"#;
        let report = sandbox
            .audit_manifest_with_function(&manifest, wasm, "run")
            .expect("custom function should run");
        assert_eq!(report.decisions[0].value, 1);
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn refusal_return_value_is_zero_and_module_can_branch_on_it() {
        let sandbox = Sandbox::new();
        let manifest =
            single_source_manifest(Some(0), Some(200), 100, Some(100), CmpPolicy::Strict);
        let wasm = r#"(module
            (import "env" "read" (func $read (param i32) (result i32)))
            (func (export "decide") (result i32)
                (if (result i32)
                    (i32.eq (call $read (i32.const 0)) (i32.const 0))
                    (then (i32.const 42))
                    (else (i32.const 1)))))"#;
        let report = sandbox
            .audit_manifest(&manifest, wasm)
            .expect("module should run");
        let outcome = &report.decisions[0];
        assert_eq!(outcome.value, 42);
        assert_eq!(outcome.accesses.len(), 1);
        assert_eq!(outcome.accesses[0].status, AccessStatus::Unavailable);
        assert_eq!(report.exit_code(), 2);
        assert!(report.has_leaks());
    }

    #[test]
    fn repeated_reads_are_recorded_in_order() {
        let sandbox = Sandbox::new();
        let manifest = make_manifest(
            vec![("src1", Some(0), Some(50)), ("src2", Some(0), Some(200))],
            vec![("dec1", 100, Some(100), vec!["src1"])],
            CmpPolicy::Strict,
        );
        let wasm = r#"(module
            (import "env" "read" (func $read (param i32) (result i32)))
            (func (export "decide") (result i32)
                (drop (call $read (i32.const 1)))
                (drop (call $read (i32.const 0)))
                (drop (call $read (i32.const 0)))
                (i32.const 0)))"#;
        let report = sandbox
            .audit_manifest(&manifest, wasm)
            .expect("module should run");
        let outcome = &report.decisions[0];
        assert_eq!(outcome.accesses.len(), 3);
        let indexes: Vec<i32> = outcome.accesses.iter().map(|a| a.index).collect();
        assert_eq!(indexes, vec![1, 0, 0]);
        assert_ne!(outcome.accesses[0].status, AccessStatus::Allowed);
        assert_eq!(outcome.accesses[1].status, AccessStatus::Allowed);
        assert_eq!(outcome.accesses[2].status, AccessStatus::Allowed);
        assert_eq!(report.total_accesses(), 3);
        assert_eq!(report.exit_code(), 2);
    }

    #[test]
    fn start_function_reads_are_recorded_as_leak() {
        let sandbox = Sandbox::new();
        let manifest =
            single_source_manifest(Some(0), Some(200), 100, Some(100), CmpPolicy::Strict);
        let wasm = r#"(module
            (import "env" "read" (func $read (param i32) (result i32)))
            (start $s)
            (func $s (drop (call $read (i32.const 0))))
            (func (export "decide") (result i32) (i32.const 0)))"#;
        let report = sandbox
            .audit_manifest(&manifest, wasm)
            .expect("module should run");
        let outcome = &report.decisions[0];
        assert_eq!(report.exit_code(), 2);
        assert_eq!(outcome.accesses.len(), 1);
        assert_eq!(outcome.accesses[0].status, AccessStatus::Unavailable);
        assert_eq!(outcome.accesses[0].source_id.as_deref(), Some("src1"));
    }

    #[test]
    fn memory_state_does_not_survive_between_decisions() {
        let sandbox = Sandbox::new();
        let manifest = make_manifest(
            vec![("src1", Some(0), Some(50))],
            vec![
                ("d1", 100, Some(100), vec!["src1"]),
                ("d2", 100, Some(100), vec!["src1"]),
            ],
            CmpPolicy::Strict,
        );
        let wasm = r#"(module
            (memory 1)
            (func (export "decide") (result i32)
                (i32.store (i32.const 0)
                    (i32.add (i32.load (i32.const 0)) (i32.const 1)))
                (i32.load (i32.const 0))))"#;
        let report = sandbox
            .audit_manifest(&manifest, wasm)
            .expect("module should run");
        assert_eq!(report.decisions.len(), 2);
        assert_eq!(report.decisions[0].value, 1);
        assert_eq!(report.decisions[1].value, 1);
        assert!(report.decisions[0].accesses.is_empty());
        assert!(report.decisions[1].accesses.is_empty());
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn all_decisions_are_audited_and_access_logs_are_isolated_after_a_leak() {
        let sandbox = Sandbox::new();
        let manifest = make_manifest(
            vec![("src1", Some(0), Some(200))],
            vec![
                ("d1", 100, Some(100), vec!["src1"]),
                ("d2", 100, Some(100), vec!["src1"]),
            ],
            CmpPolicy::Strict,
        );
        let report = sandbox
            .audit_manifest(&manifest, read_index_wasm(0))
            .expect("module should run");
        assert_eq!(report.decisions.len(), 2);
        for outcome in &report.decisions {
            assert_eq!(outcome.accesses.len(), 1);
            assert_eq!(outcome.accesses[0].status, AccessStatus::Unavailable);
        }
        assert_eq!(report.decisions[0].decision_id, "d1");
        assert_eq!(report.decisions[1].decision_id, "d2");
        assert_eq!(report.total_accesses(), 2);
        assert_eq!(report.exit_code(), 2);
    }

    #[test]
    fn source_indices_follow_manifest_order_not_sorted_ids() {
        let sandbox = Sandbox::new();
        let manifest = make_manifest(
            vec![("zeta", Some(0), Some(50)), ("alpha", Some(0), Some(50))],
            vec![("dec1", 100, Some(100), vec!["zeta", "alpha"])],
            CmpPolicy::Strict,
        );
        let report = sandbox
            .audit_manifest(&manifest, read_index_wasm(0))
            .expect("module should run");
        let outcome = &report.decisions[0];
        assert_eq!(outcome.value, 1);
        assert_eq!(outcome.accesses.len(), 1);
        assert_eq!(outcome.accesses[0].source_id.as_deref(), Some("zeta"));
        assert_eq!(outcome.accesses[0].status, AccessStatus::Allowed);
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn invalid_wasm_bytes_fail_at_load() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);

        let err = sandbox
            .load_module(b"not valid wasm")
            .expect_err("invalid bytes must fail");
        assert!(matches!(err, SandboxError::Load(_)), "got {:?}", err);
        assert_eq!(err.exit_code(), 1);

        let err = sandbox
            .audit_manifest(&manifest, b"not valid wasm")
            .expect_err("invalid bytes must fail");
        assert!(matches!(err, SandboxError::Load(_)), "got {:?}", err);
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn initial_memory_above_limit_fails_instantiation() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);
        // 300 pages = 19.2 MiB > 16 MiB limit.
        let wasm = r#"(module
            (memory 300)
            (func (export "decide") (result i32) (i32.const 0)))"#;
        let err = sandbox
            .audit_manifest(&manifest, wasm)
            .expect_err("initial memory above limit must fail");
        assert!(matches!(err, SandboxError::Execution(_)), "got {:?}", err);
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn initial_table_above_limit_fails_instantiation() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);
        let wasm = r#"(module
            (table 20000 funcref)
            (func (export "decide") (result i32) (i32.const 0)))"#;
        let err = sandbox
            .audit_manifest(&manifest, wasm)
            .expect_err("initial table above limit must fail");
        assert!(matches!(err, SandboxError::Execution(_)), "got {:?}", err);
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn entry_point_must_be_function_with_valid_signature() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);
        let cases = [
            r#"(module
                (func (export "decide") (param i32) (result i32) (local.get 0)))"#,
            r#"(module
                (func (export "decide") (result i64) (i64.const 0)))"#,
            r#"(module
                (global (export "decide") (mut i32) (i32.const 0)))"#,
        ];
        for wasm in cases {
            let err = sandbox
                .audit_manifest(&manifest, wasm)
                .expect_err("invalid entry point must fail");
            assert!(matches!(err, SandboxError::Execution(_)), "got {:?}", err);
            assert_eq!(err.exit_code(), 1);
        }
    }

    #[test]
    fn missing_export_is_error_even_with_zero_decisions() {
        let sandbox = Sandbox::new();
        let manifest = make_manifest(vec![], vec![], CmpPolicy::Strict);

        let missing = r#"(module (func (export "other") (result i32) (i32.const 1)))"#;
        let err = sandbox
            .audit_manifest(&manifest, missing)
            .expect_err("missing export must fail even without decisions");
        assert!(matches!(err, SandboxError::Execution(_)), "got {:?}", err);
        assert_eq!(err.exit_code(), 1);

        let valid = r#"(module (func (export "decide") (result i32) (i32.const 0)))"#;
        let report = sandbox
            .audit_manifest(&manifest, valid)
            .expect("valid export with zero decisions should pass");
        assert!(report.decisions.is_empty());
        assert_eq!(report.exit_code(), 0);
        assert!(report.passed());
        assert_eq!(report.total_accesses(), 0);
    }

    #[test]
    fn table_grow_above_limit_returns_minus_one() {
        let sandbox = Sandbox::new();
        let manifest = single_source_manifest(Some(0), Some(50), 100, Some(100), CmpPolicy::Strict);
        let wasm = r#"(module
            (table $t 1 funcref)
            (func (export "decide") (result i32)
                (table.grow $t (ref.null func) (i32.const 20000))))"#;
        let report = sandbox
            .audit_manifest(&manifest, wasm)
            .expect("module should run");
        assert_eq!(report.decisions[0].value, -1);
        assert_eq!(report.exit_code(), 0);
        assert!(report.decisions[0].accesses.is_empty());
    }
}
