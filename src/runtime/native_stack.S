#if defined(__x86_64__)
    .text
    /* Jump target of the next lwk_enter_guest_native call.  Holding it in a
     * register would leave that register dirty at the guest's first
     * instruction, and a driver that snapshots its context would save it (the
     * packer does).  Memory keeps every GPR at its documented value. */
    .local lwk_guest_entry_target
    .comm lwk_guest_entry_target,8,8
    .globl lwk_enter_guest_native
lwk_enter_guest_native:
    /* SysV: RDI=context, RSI=entry, RDX=guest_rsp, RCX/R8=guest args. */
    movq %rsp, 0(%rdi)
    movq %rbx, 8(%rdi)
    movq %rbp, 16(%rdi)
    movq %r12, 24(%rdi)
    movq %r13, 32(%rdi)
    movq %r14, 40(%rdi)
    movq %r15, 48(%rdi)
    movq $0, 56(%rdi)
    movabsq $0x4C574B4354583031, %rax
    movq %rax, 64(%rdi)
    movl $1, 72(%rdi)
    movl $1, 76(%rdi)
    movq %rdx, 80(%rdi)
    movq %rdx, %r10
    movdqu %xmm6, 120(%rdi)
    movdqu %xmm7, 136(%rdi)
    movdqu %xmm8, 152(%rdi)
    movdqu %xmm9, 168(%rdi)
    movdqu %xmm10, 184(%rdi)
    movdqu %xmm11, 200(%rdi)
    movdqu %xmm12, 216(%rdi)
    movdqu %xmm13, 232(%rdi)
    movdqu %xmm14, 248(%rdi)
    movdqu %xmm15, 264(%rdi)
    stmxcsr 280(%rdi)
    movq 288(%rdi), %rax
    movq 296(%rdi), %r8
    movq 304(%rdi), %r9
    movq 312(%rdi), %r11
    movq 320(%rdi), %rcx
    movq 328(%rdi), %rdx
    movq %rsi, lwk_guest_entry_target(%rip)
    movq %r10, %rsp
    /* The host callee-saved registers (and RDI, which is this context pointer)
     * are still live here: they were saved above for the host return, but the
     * guest must never observe them.  A driver that captures a CONTEXT (for
     * example when the packer snapshots its VM state) would otherwise spill
     * ASLR host addresses into the guest stack, where they change every run and
     * diverge from any other runtime.  Zero every register that is not part of
     * the explicit guest entry contract (RAX, RCX, RDX, R8, R9, R11, RSP). */
    xorl %ebx, %ebx
    xorl %ebp, %ebp
    xorl %edi, %edi
    xorl %esi, %esi
    xorl %r12d, %r12d
    xorl %r13d, %r13d
    xorl %r14d, %r14d
    xorl %r15d, %r15d
    xorl %r10d, %r10d
    jmp *lwk_guest_entry_target(%rip)

    .globl lwk_resume_guest_native
lwk_resume_guest_native:
    /* RDI=context, RSP is changed to the saved host call frame. */
    movq 8(%rdi), %rbx
    movq 16(%rdi), %rbp
    movq 24(%rdi), %r12
    movq 32(%rdi), %r13
    movq 40(%rdi), %r14
    movq 48(%rdi), %r15
    movq 56(%rdi), %rax
    movdqu 120(%rdi), %xmm6
    movdqu 136(%rdi), %xmm7
    movdqu 152(%rdi), %xmm8
    movdqu 168(%rdi), %xmm9
    movdqu 184(%rdi), %xmm10
    movdqu 200(%rdi), %xmm11
    movdqu 216(%rdi), %xmm12
    movdqu 232(%rdi), %xmm13
    movdqu 248(%rdi), %xmm14
    movdqu 264(%rdi), %xmm15
    ldmxcsr 280(%rdi)
    movq 0(%rdi), %rsp
    ret

    /* Immutable continuation entry points. Each has a distinct address so a
     * frame cannot substitute one continuation kind for another. */
    .globl lwk_driver_return_continuation
lwk_driver_return_continuation:
    jmp lwk_resume_guest_native

    .globl lwk_stub_return_continuation
lwk_stub_return_continuation:
    jmp lwk_resume_guest_native

    .globl lwk_callback_return_continuation
lwk_callback_return_continuation:
    jmp lwk_resume_guest_native

    .globl lwk_exception_return_continuation
lwk_exception_return_continuation:
    jmp lwk_resume_guest_native

    .globl lwk_call_on_runtime_stack
lwk_call_on_runtime_stack:
    /* SysV: RDI=context, RSI=runtime stack, RDX=function, RCX=argument. */
    movq %rsp, 0(%rdi)
    movq %rbx, 8(%rdi)
    movq %rbp, 16(%rdi)
    movq %r12, 24(%rdi)
    movq %r13, 32(%rdi)
    movq %r14, 40(%rdi)
    movq %r15, 48(%rdi)
    movq %rdx, 64(%rdi)
    movq %rcx, 72(%rdi)
    movdqu %xmm6, 80(%rdi)
    movdqu %xmm7, 96(%rdi)
    movdqu %xmm8, 112(%rdi)
    movdqu %xmm9, 128(%rdi)
    movdqu %xmm10, 144(%rdi)
    movdqu %xmm11, 160(%rdi)
    movdqu %xmm12, 176(%rdi)
    movdqu %xmm13, 192(%rdi)
    movdqu %xmm14, 208(%rdi)
    movdqu %xmm15, 224(%rdi)
    stmxcsr 240(%rdi)
    movq 16(%rsi), %rax
    addq 24(%rsi), %rax
    andq $-16, %rax
    movq %rax, 56(%rdi)
    movq %rdi, %r12
    movq %rax, %rsp
    movq %rcx, %rdi
    call *%rdx
    movq %r12, %rdi
    movq 8(%rdi), %rbx
    movq 16(%rdi), %rbp
    movq 24(%rdi), %r12
    movq 32(%rdi), %r13
    movq 40(%rdi), %r14
    movq 48(%rdi), %r15
    movdqu 80(%rdi), %xmm6
    movdqu 96(%rdi), %xmm7
    movdqu 112(%rdi), %xmm8
    movdqu 128(%rdi), %xmm9
    movdqu 144(%rdi), %xmm10
    movdqu 160(%rdi), %xmm11
    movdqu 176(%rdi), %xmm12
    movdqu 192(%rdi), %xmm13
    movdqu 208(%rdi), %xmm14
    movdqu 224(%rdi), %xmm15
    ldmxcsr 240(%rdi)
    movq 0(%rdi), %rsp
    ret

    .globl lwk_p0_observed_lea
    .data
    .align 8
lwk_p0_observed_lea:
    .quad 0
    .globl lwk_p0_observed_call_return
lwk_p0_observed_call_return:
    .quad 0
    .globl lwk_p0_observed_child_rsp
lwk_p0_observed_child_rsp:
    .quad 0

    .text
    .globl lwk_p0_guest_entry
lwk_p0_guest_entry:
    movq %rsp, %r15
    leaq 0x40(%rsp), %rax
    movq %rax, lwk_p0_observed_lea(%rip)
    notq %rax
    shlq $6, %rax
    pushq %rax
    popq %rbx
    call lwk_p0_guest_child
    ret

lwk_p0_guest_child:
    movq (%rsp), %rax
    movq %rax, lwk_p0_observed_call_return(%rip)
    movq %rsp, %rcx
    movq %rcx, lwk_p0_observed_child_rsp(%rip)
    leaq 0x20(%rsp), %rdx
    ret

#endif
