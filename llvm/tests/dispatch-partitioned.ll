; Both SCC entries are reachable directly from entry.
define i32 @method_irreducible(i32 noundef %length, i32 noundef %value, i1 noundef %start_left) {
entry:
  br i1 %start_left, label %left, label %right
left:
  %li = phi i32 [ 0, %entry ], [ %rn, %right ]
  %lv = phi i32 [ %value, %entry ], [ %rout, %right ]
  %lout = add i32 %lv, %li
  %ln = add i32 %li, 1
  %ldone = icmp uge i32 %ln, %length
  br i1 %ldone, label %left_ret, label %right
right:
  %ri = phi i32 [ 0, %entry ], [ %ln, %left ]
  %rv = phi i32 [ %value, %entry ], [ %lout, %left ]
  %rout = xor i32 %rv, %ri
  %rn = add i32 %ri, 1
  %rdone = icmp uge i32 %rn, %length
  br i1 %rdone, label %right_ret, label %left
left_ret:
  ret i32 %lout
right_ret:
  ret i32 %rout
}

define i32 @method_nested(i32 noundef %limit, i32 noundef %value) {
entry:
  br label %outer
outer:
  %index = phi i32 [ 0, %entry ], [ %next_index, %outer_tail ]
  %acc = phi i32 [ %value, %entry ], [ %result, %outer_tail ]
  %more = icmp ult i32 %index, %limit
  br i1 %more, label %inner, label %exit
inner:
  %j = phi i32 [ 0, %outer ], [ %next_j, %accumulate ]
  %result = phi i32 [ %acc, %outer ], [ %changed, %accumulate ]
  %more_j = icmp ule i32 %j, %index
  br i1 %more_j, label %body, label %latch
body:
  %term = xor i32 %index, %j
  br label %accumulate
accumulate:
  %changed = add i32 %result, %term
  %next_j = add i32 %j, 1
  br label %inner
latch:
  %next_index = add i32 %index, 1
  br label %outer_tail
outer_tail:
  br label %outer
exit:
  ret i32 %acc
}

define i32 @method_partition_switch(ptr noundef %memory, i32 noundef %key) memory(argmem: readwrite) {
entry:
  %old = load volatile i32, ptr %memory
  switch i32 %key, label %fallback [
    i32 -7, label %negative
    i32 0, label %fallback
    i32 1, label %positive
    i32 2, label %positive
    i32 3, label %keep
    i32 11, label %negative
  ]
negative:
  %decreased = sub i32 %old, 3
  store volatile i32 %decreased, ptr %memory
  br label %join
positive:
  %increased = add i32 %old, 13
  store volatile i32 %increased, ptr %memory
  br label %join
fallback:
  %negated = xor i32 %old, -1
  store volatile i32 %negated, ptr %memory
  br label %join
keep:
  ret i32 17
join:
  %result = phi i32 [ %decreased, %negative ], [ %increased, %positive ], [ %negated, %fallback ]
  ret i32 %result
}

define i32 @method_timing_fence(i32 noundef %value, i32 noundef %limit) "native-no-control-flow" {
entry:
  %result = add i32 %value, %limit
  %below = icmp slt i32 %value, %limit
  br i1 %below, label %below_ret, label %above_ret
below_ret:
  ret i32 %result
above_ret:
  ret i32 %value
}

define i32 @method_redundant_comparison(i32 noundef %x, i32 noundef %y) {
entry:
  %test = icmp slt i32 %x, %y
  br i1 %test, label %return, label %return
return:
  %arg = phi i32 [ %x, %entry ], [ %x, %entry ]
  ret i32 %arg
}

define i32 @method_disconnected(i1 noundef %flag) {
entry:
  br i1 %flag, label %yes, label %no
yes:
  ret i32 39
no:
  ret i32 71
dead0:
  ret i32 0
dead1:
  ret i32 1
dead2:
  ret i32 2
dead3:
  ret i32 3
dead4:
  ret i32 4
}

define i32 @method_direct_arithmetic(i32 noundef %a, i32 noundef %b) {
entry:
  %sum = add i32 %a, %b
  %product = mul i32 %sum, 5
  %result = sub i32 %product, %b
  ret i32 %result
}
