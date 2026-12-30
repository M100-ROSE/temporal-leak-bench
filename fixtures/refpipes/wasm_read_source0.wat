(module
  (import "env" "read" (func $read (param i32) (result i32)))
  (func (export "decide") (result i32)
    (call $read (i32.const 0))))
