# What are credential hooks?

* Credential hooks, also known as security hooks or LSM hooks, are mechanisms used in Linux kernel security modules (LSMs) to intercept and control operations related to user credentials.

* In the Linux kernel, user credentials (struct cred) represent the identity and privileges associated with a process. Different security modules, such as SELinux, AppArmor, and Smack, can define credential hooks to enforce security policies and perform additional checks and modifications on user credentials during various operations.

* When a specific event or operation related to credentials occurs, such as credential allocation, credential transfer, or credential freeing, the corresponding credential hook function defined by a security module is invoked. These hooks allow the security module to inspect, modify, or deny the operation based on its specific policies and rules.

* By using credential hooks, security modules can augment the kernel's default behavior and enforce fine-grained security policies tailored to their specific requirements. These hooks provide a modular and flexible framework for integrating different security mechanisms into the Linux kernel.

* Tried reading from this link but did not understand much:
  https://www.kernel.org/doc/html/latest/security/credentials.html

## Credential hooks in security/security.c

 * Looking for regex (* _security) to find how grep commands work
  `grep "security_" security/security.c | grep "_cred"`

   1. int security_bprm_creds_for_exec(struct linux_binprm *bprm)

   2. int security_bprm_creds_from_file(struct linux_binprm *bprm, struct file *file)

   3. void security_bprm_committing_creds(struct linux_binprm *bprm)

   4. void security_bprm_committed_creds(struct linux_binprm *bprm)

   5. int security_cred_alloc_blank(struct cred *cred, gfp_t gfp)

   6. void security_cred_free(struct cred *cred)

   7. int security_prepare_creds(struct cred *new, const struct cred *old, gfp_t gfp)

   8. void security_transfer_creds(struct cred *new, const struct cred *old)

   9. int security_post_notification(const struct cred *w_cred,

   10. int security_uring_override_creds(const struct cred *new)

# security_cred_alloc_blank()

* https://github.com/KhadijaKamran/Analyzing-Linux-Security-Subsystems/wiki/security_cred_alloc_blank(...)
* https://github.com/LinuxSecurityModule/kernel/blob/stable-6.4/security/security.c#L2865

# security_capget(...) 
* https://github.com/LinuxSecurityModule/kernel/blob/stable-6.4/security/security.c#L896
* https://github.com/KhadijaKamran/Analyzing-Linux-Security-Subsystems/wiki/security_capget(...)



