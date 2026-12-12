define i32 @method_scalar(i1 noundef %condition, i32 noundef %a, i32 noundef %b) {
  %value = select i1 %condition, i32 %a, i32 %b
  ret i32 %value
}

define i32 @scalar(i32 %condition, i32 %a, i32 %b) {
  %bit = trunc i32 %condition to i1
  %value = call i32 @method_scalar(i1 %bit, i32 %a, i32 %b)
  ret i32 %value
}

define i1 @method_boolean(i1 noundef %condition, i1 noundef %a, i1 noundef %b) {
  %value = select i1 %condition, i1 %a, i1 %b
  ret i1 %value
}

define i32 @boolean_select(i32 %condition, i32 %a, i32 %b) {
  %bit = trunc i32 %condition to i1
  %left = trunc i32 %a to i1
  %right = trunc i32 %b to i1
  %value = call i1 @method_boolean(i1 %bit, i1 %left, i1 %right)
  %result = zext i1 %value to i32
  ret i32 %result
}

define float @method_float(i1 noundef %condition, float noundef %a, float noundef %b) {
  %value = select i1 %condition, float %a, float %b
  ret float %value
}

define i32 @float_select(i32 %condition, i32 %a, i32 %b) {
  %bit = trunc i32 %condition to i1
  %left = bitcast i32 %a to float
  %right = bitcast i32 %b to float
  %value = call float @method_float(i1 %bit, float %left, float %right)
  %result = bitcast float %value to i32
  ret i32 %result
}

define <2 x double> @method_vector_double(<2 x i1> noundef %condition, <2 x double> noundef %a, <2 x double> noundef %b) {
  %value = select <2 x i1> %condition, <2 x double> %a, <2 x double> %b
  ret <2 x double> %value
}

define void @vector_double_select(i32 %condition, ptr %a, ptr %b, ptr %out) {
  %bit0 = trunc i32 %condition to i1
  %shifted = lshr i32 %condition, 1
  %bit1 = trunc i32 %shifted to i1
  %lane0 = insertelement <2 x i1> poison, i1 %bit0, i32 0
  %mask = insertelement <2 x i1> %lane0, i1 %bit1, i32 1
  %left = load <2 x double>, ptr %a, align 8
  %right = load <2 x double>, ptr %b, align 8
  %value = call <2 x double> @method_vector_double(<2 x i1> %mask, <2 x double> %left, <2 x double> %right)
  store <2 x double> %value, ptr %out, align 8
  ret void
}

define <4 x i32> @method_vector(<4 x i1> noundef %condition, <4 x i32> noundef %a, <4 x i32> noundef %b) {
  %value = select <4 x i1> %condition, <4 x i32> %a, <4 x i32> %b
  ret <4 x i32> %value
}

define <4 x i32> @method_splat(i1 noundef %condition, <4 x i32> noundef %a, <4 x i32> noundef %b) {
  %value = select i1 %condition, <4 x i32> %a, <4 x i32> %b
  ret <4 x i32> %value
}

define void @vector(i32 %condition, ptr %a, ptr %b, ptr %out, ptr %uniform_out) {
  %bit = trunc i32 %condition to i1
  %shift1 = lshr i32 %condition, 1
  %shift2 = lshr i32 %condition, 2
  %shift3 = lshr i32 %condition, 3
  %bit1 = trunc i32 %shift1 to i1
  %bit2 = trunc i32 %shift2 to i1
  %bit3 = trunc i32 %shift3 to i1
  %lane0 = insertelement <4 x i1> poison, i1 %bit, i32 0
  %lane1 = insertelement <4 x i1> %lane0, i1 %bit1, i32 1
  %lane2 = insertelement <4 x i1> %lane1, i1 %bit2, i32 2
  %mask = insertelement <4 x i1> %lane2, i1 %bit3, i32 3
  %left = load <4 x i32>, ptr %a, align 4
  %right = load <4 x i32>, ptr %b, align 4
  %value = call <4 x i32> @method_vector(<4 x i1> %mask, <4 x i32> %left, <4 x i32> %right)
  %uniform = call <4 x i32> @method_splat(i1 %bit, <4 x i32> %left, <4 x i32> %right)
  store <4 x i32> %value, ptr %out, align 4
  store <4 x i32> %uniform, ptr %uniform_out, align 4
  ret void
}

define <4 x i32> @method_vector_arith(<4 x i32> %a, <4 x i32> %b) {
  %add = add <4 x i32> %a, %b
  %sub = sub <4 x i32> %a, %b
  %answer = mul <4 x i32> %add, %sub
  ret <4 x i32> %answer
}

define void @vector_arith(ptr %a, ptr %b, ptr %out) {
  %left = load <4 x i32>, ptr %a, align 4
  %right = load <4 x i32>, ptr %b, align 4
  %value = call <4 x i32> @method_vector_arith(<4 x i32> %left, <4 x i32> %right)
  store <4 x i32> %value, ptr %out, align 4
  ret void
}

define i32 @method_chain(i32 noundef %a, i32 noundef %b, i32 noundef %c) {
  %c0 = icmp ult i32 %a, %b
  %c1 = icmp ult i32 %b, %c
  %c2 = icmp ult i32 %c, %a
  %value0 = select i1 %c0, i32 %a, i32 %b
  %value1 = select i1 %c1, i32 %value0, i32 %c
  %value2 = select i1 %c2, i32 %value1, i32 %a
  ret i32 %value2
}

define i32 @method_switch(i32 %selector) {
entry:
  switch i32 %selector, label %value0 [
    i32 18, label %value1
    i32 19, label %value1
    i32 -1, label %value2
    i32 -2147483648, label %value3
    i32 2147483647, label %value3
  ], !prof !0
value1:
  br label %exit
value2:
  br label %exit
value3:
  br label %exit
value0:
  br label %exit
exit:
  %value = phi i32 [0, %value0], [1, %value1], [2, %value2], [3, %value3]
  ret i32 %value
}

define i32 @method_switch_loop(i32 %limit) {
entry:
  br label %body
body:
  %count = phi i32 [0, %entry], [%next, %back]
  %sum = phi i32 [0, %entry], [%updated, %back]
  switch i32 %count, label %back [
    i32 1, label %add
    i32 2, label %add
    i32 7, label %back
  ]
add:
  %special = add i32 %sum, 17
  br label %back
back:
  %part = phi i32 [%sum, %body], [%sum, %body], [%special, %add]
  %updated = add i32 %part, %count
  %next = add i32 %count, 1
  %again = icmp ult i32 %next, %limit
  br i1 %again, label %body, label %exit
exit:
  ret i32 %updated
}

define i32 @method_switch_narrow(i4 %selector) {
  switch i4 %selector, label %otherwise [
    i4 -8, label %a
    i4 -1, label %b
    i4 0, label %c
    i4 5, label %d
  ]
a:
  ret i32 19
b:
  ret i32 32
c:
  ret i32 25
d:
  ret i32 18
otherwise:
  ret i32 7
}

define i32 @switch_narrow(i32 %selector) {
  %nibble = trunc i32 %selector to i4
  %value = call i32 @method_switch_narrow(i4 %nibble)
  ret i32 %value
}

define i32 @method_switch_wide(i64 %selector) {
  switch i64 %selector, label %otherwise [
    i64 -9223372036854775808, label %a
    i64 9223372036854775807, label %b
    i64 -1, label %c
    i64 6, label %d
  ]
a:
  ret i32 201
b:
  ret i32 202
c:
  ret i32 203
d:
  ret i32 204
otherwise:
  ret i32 250
}

!0 = !{!"branch_weights", i32 29, i32 3, i32 17, i32 5, i32 10, i32 71}
