## Function Definition
```
/**
 * security_capget() - Get the capability sets for a process
 * @target: target process
 * @effective: effective capability set
 * @inheritable: inheritable capability set
 * @permitted: permitted capability set
 *
 * Get the @effective, @inheritable, and @permitted capability sets for the
 * @target process.  The hook may also perform permission checking to determine
 * if the current process is allowed to see the capability sets of the @target
 * process.
 *
 * Return: Returns 0 if the capability sets were successfully obtained.
 */
int security_capget(const struct task_struct *target,
		    kernel_cap_t *effective,
		    kernel_cap_t *inheritable,
		    kernel_cap_t *permitted)
{
	return call_int_hook(capget, 0, target,
			     effective, inheritable, permitted);
}
```

The first parameter to the function "target" is queried for the capabilities of the task and the different capability sets are returned to the LSM hook caller in the "effective", "inheritable", and "permitted" arguments.  However, let's check to make sure that is what is really happening.

If we look at the LSM hook definition in security/security.c we call that it calls the "capget" hook of each LSM that registers a hook implementation for that LSM hook.  We know this because the first argument to the "call_int_hook(...)" call made in security_capget() is the name of the hook:

```
int security_capget(...)
{
      return call_int_hook(capget, 0, target,effective, inheritable, permitted);
}
```

Now that we know we are looking for LSMs which registered a "capget" hook, let's search through the code using "grep" and "find".  We know that a LSM must use the LSM_HOOK_INIT(...) macro to register a hook implementation, so let's use this command line to see what we can find:

`grep "LSM_HOOK_INIT" $(find security/ -type f) | grep "capget"`

security/apparmor/lsm.c:        LSM_HOOK_INIT(capget, apparmor_capget),
security/selinux/hooks.c:       LSM_HOOK_INIT(capget, selinux_capget),
security/commoncap.c:   LSM_HOOK_INIT(capget, cap_capget),

## Capability code's implementation

... the results show three LSMs which registrer implementations for the "capget" hook: AppArmor, SELinux, and the normal capability code (security/commoncap.c).  Let's look at the capability code's implementation, which we now know is defined as "cap_capget()" based on the second argument in the LSM_HOOK_INIT() macro.  Looking at the function we see the following:

```
/**
 * cap_capget - Retrieve a task's capability sets
 * @target: The task from which to retrieve the capability sets
 * @effective: The place to record the effective set
 * @inheritable: The place to record the inheritable set
 * @permitted: The place to record the permitted set
 *
 * This function retrieves the capabilities of the nominated task and returns
 * them to the caller.
 */
int cap_capget(struct task_struct *target, kernel_cap_t *effective,
             kernel_cap_t *inheritable, kernel_cap_t *permitted)
{
      const struct cred *cred;

      /* Derived from kernel/capability.c:sys_capget. */
      rcu_read_lock();
      cred = __task_cred(target);
      *effective   = cred->cap_effective;
      *inheritable = cred->cap_inheritable;
      *permitted   = cred->cap_permitted;
      rcu_read_unlock();
      return 0;
}
```

... and it looks like our initial theory of the "effective", "inheritable", and "permitted" arguments returning the capability information of the "target" task is correct.  This means that we can't mark "effective", "inheritable", or "permitted" as "const" since they are changing, but we may be able to mark the first argument "target" as "const" since we shouldn't be changing it in the LSM hook.  The next step would be to make the change and recompile the kernel to ensure that there wasn't a const/non-const mismatch in the changes, and keep updating the kernel until either all of the compilation problems have been resolved, or we run into an issue that prevents us from marking the first argument as "const".


## Target Parameter to Constant

* Download kernel from the link https://github.com/LinuxSecurityModule/kernel/tree/main 
* make menuconfig
* make command took forever
* changed target to const and run `make security/` to find the error in security/security.c
* Also made changes in include/linux/security.h 
* Run the `make security\` command again

```
security/security.c: In function ‘security_capget’:
security/security.c:901:41: warning: passing argument 1 of ‘P->hook.capget’ discards ‘const’ qualifier from pointer target type [-Wdiscarded-qualifiers]
  901 |         return call_int_hook(capget, 0, target,
      |                                         ^~~~~~
security/security.c:779:43: note: in definition of macro ‘call_int_hook’
  779 |                         RC = P->hook.FUNC(__VA_ARGS__);         \
      |                                           ^~~~~~~~~~~
security/security.c:901:41: note: expected ‘struct task_struct *’ but argument is of type ‘const struct task_struct *’
  901 |         return call_int_hook(capget, 0, target,
      |                                         ^~~~~~
security/security.c:779:43: note: in definition of macro ‘call_int_hook’
  779 |                         RC = P->hook.FUNC(__VA_ARGS__);         \
      |                                           ^~~~~~~~~~~
```


Tried to solve the problem by making more changes to the files. Stuck with the following error
```
In file included from security/commoncap.c:9:
security/commoncap.c:1448:31: error: initialization of ‘int (*)(struct task_struct *, kernel_cap_t *, kernel_cap_t *, kernel_cap_t *)’ from incompatible pointer type ‘int (*)(const struct task_struct *, kernel_cap_t *, kernel_cap_t *, kernel_cap_t *)’ [-Werror=incompatible-pointer-types]
 1448 |         LSM_HOOK_INIT(capget, cap_capget),
      |                               ^~~~~~~~~~
./include/linux/lsm_hooks.h:81:64: note: in definition of macro ‘LSM_HOOK_INIT’
   81 |         { .head = &security_hook_heads.HEAD, .hook = { .HEAD = HOOK } }
      |                                                                ^~~~
security/commoncap.c:1448:31: note: (near initialization for ‘capability_hooks[4].hook.capget’)
 1448 |         LSM_HOOK_INIT(capget, cap_capget),
      |                               ^~~~~~~~~~
./include/linux/lsm_hooks.h:81:64: note: in definition of macro ‘LSM_HOOK_INIT’
   81 |         { .head = &security_hook_heads.HEAD, .hook = { .HEAD = HOOK } }
```

## include/linux/lsm_hook_defs.h

After making changes to this file the above error was removed.

## git diff
```
diff --git a/include/linux/lsm_hook_defs.h b/include/linux/lsm_hook_defs.h
index 6bb55e61e8e8..fd3844e11077 100644
--- a/include/linux/lsm_hook_defs.h
+++ b/include/linux/lsm_hook_defs.h
@@ -36,7 +36,7 @@ LSM_HOOK(int, 0, binder_transfer_file, const struct cred *from,
 LSM_HOOK(int, 0, ptrace_access_check, struct task_struct *child,
         unsigned int mode)
 LSM_HOOK(int, 0, ptrace_traceme, struct task_struct *parent)
-LSM_HOOK(int, 0, capget, struct task_struct *target, kernel_cap_t *effective,
+LSM_HOOK(int, 0, capget, const struct task_struct *target, kernel_cap_t *effective,
         kernel_cap_t *inheritable, kernel_cap_t *permitted)
 LSM_HOOK(int, 0, capset, struct cred *new, const struct cred *old,
         const kernel_cap_t *effective, const kernel_cap_t *inheritable,
diff --git a/include/linux/security.h b/include/linux/security.h
index e2734e9e44d5..8b7d0b2ec1a4 100644
--- a/include/linux/security.h
:...skipping...
diff --git a/include/linux/lsm_hook_defs.h b/include/linux/lsm_hook_defs.h
index 6bb55e61e8e8..fd3844e11077 100644
--- a/include/linux/lsm_hook_defs.h
+++ b/include/linux/lsm_hook_defs.h
@@ -36,7 +36,7 @@ LSM_HOOK(int, 0, binder_transfer_file, const struct cred *from,
 LSM_HOOK(int, 0, ptrace_access_check, struct task_struct *child,
         unsigned int mode)
 LSM_HOOK(int, 0, ptrace_traceme, struct task_struct *parent)
-LSM_HOOK(int, 0, capget, struct task_struct *target, kernel_cap_t *effective,
+LSM_HOOK(int, 0, capget, const struct task_struct *target, kernel_cap_t *effective,
         kernel_cap_t *inheritable, kernel_cap_t *permitted)
 LSM_HOOK(int, 0, capset, struct cred *new, const struct cred *old,
         const kernel_cap_t *effective, const kernel_cap_t *inheritable,
diff --git a/include/linux/security.h b/include/linux/security.h
index e2734e9e44d5..8b7d0b2ec1a4 100644
--- a/include/linux/security.h
+++ b/include/linux/security.h
@@ -145,7 +145,7 @@ extern int cap_capable(const struct cred *cred, struct user_namespace *ns,
 extern int cap_settime(const struct timespec64 *ts, const struct timezone *tz);
 extern int cap_ptrace_access_check(struct task_struct *child, unsigned int mode);
 extern int cap_ptrace_traceme(struct task_struct *parent);
-extern int cap_capget(struct task_struct *target, kernel_cap_t *effective, kernel_cap_t *inheritable, kernel_cap_t *permitted);
+extern int cap_capget(const struct task_struct *target, kernel_cap_t *effective, kernel_cap_t *inheritable, kernel_cap_t *permitted);
 extern int cap_capset(struct cred *new, const struct cred *old,
                      const kernel_cap_t *effective,
                      const kernel_cap_t *inheritable,
@@ -271,7 +271,7 @@ int security_binder_transfer_file(const struct cred *from,
:...skipping...
diff --git a/include/linux/lsm_hook_defs.h b/include/linux/lsm_hook_defs.h
index 6bb55e61e8e8..fd3844e11077 100644
--- a/include/linux/lsm_hook_defs.h
+++ b/include/linux/lsm_hook_defs.h
@@ -36,7 +36,7 @@ LSM_HOOK(int, 0, binder_transfer_file, const struct cred *from,
 LSM_HOOK(int, 0, ptrace_access_check, struct task_struct *child,
         unsigned int mode)
 LSM_HOOK(int, 0, ptrace_traceme, struct task_struct *parent)
-LSM_HOOK(int, 0, capget, struct task_struct *target, kernel_cap_t *effective,
+LSM_HOOK(int, 0, capget, const struct task_struct *target, kernel_cap_t *effective,
         kernel_cap_t *inheritable, kernel_cap_t *permitted)
 LSM_HOOK(int, 0, capset, struct cred *new, const struct cred *old,
         const kernel_cap_t *effective, const kernel_cap_t *inheritable,
diff --git a/include/linux/security.h b/include/linux/security.h
index e2734e9e44d5..8b7d0b2ec1a4 100644
--- a/include/linux/security.h
+++ b/include/linux/security.h
@@ -145,7 +145,7 @@ extern int cap_capable(const struct cred *cred, struct user_namespace *ns,
 extern int cap_settime(const struct timespec64 *ts, const struct timezone *tz);
 extern int cap_ptrace_access_check(struct task_struct *child, unsigned int mode);
 extern int cap_ptrace_traceme(struct task_struct *parent);
-extern int cap_capget(struct task_struct *target, kernel_cap_t *effective, kernel_cap_t *inheritable, kernel_cap_t *permitted);
+extern int cap_capget(const struct task_struct *target, kernel_cap_t *effective, kernel_cap_t *inheritable, kernel_cap_t *permitted);
 extern int cap_capset(struct cred *new, const struct cred *old,
                      const kernel_cap_t *effective,
                      const kernel_cap_t *inheritable,
@@ -271,7 +271,7 @@ int security_binder_transfer_file(const struct cred *from,
                                  const struct cred *to, struct file *file);
 int security_ptrace_access_check(struct task_struct *child, unsigned int mode);
 int security_ptrace_traceme(struct task_struct *parent);
-int security_capget(struct task_struct *target,
+int security_capget(const struct task_struct *target,
                    kernel_cap_t *effective,
                    kernel_cap_t *inheritable,
                    kernel_cap_t *permitted);
@@ -553,7 +553,7 @@ static inline int security_ptrace_traceme(struct task_struct *parent)
        return cap_ptrace_traceme(parent);
 }
 
-static inline int security_capget(struct task_struct *target,
+static inline int security_capget(const struct task_struct *target,
                                   kernel_cap_t *effective,
                                   kernel_cap_t *inheritable,
                                   kernel_cap_t *permitted)
diff --git a/kernel/capability.c b/kernel/capability.c
index 1a2795102ae4..4be3fda17064 100644
--- a/kernel/capability.c
+++ b/kernel/capability.c
@@ -112,8 +112,8 @@ static inline int cap_get_target_pid(pid_t pid, kernel_cap_t *pEp,
        int ret;
 
        if (pid && (pid != task_pid_vnr(current))) {
-               struct task_struct *target;
-
+               const struct task_struct *target;
+               prinsst("HIIIIII");
                rcu_read_lock();
 
                target = find_task_by_vpid(pid);
diff --git a/security/apparmor/lsm.c b/security/apparmor/lsm.c
index f431251ffb91..d94c1b2ef6c0 100644
--- a/security/apparmor/lsm.c
+++ b/security/apparmor/lsm.c
@@ -144,7 +144,7 @@ static int apparmor_ptrace_traceme(struct task_struct *parent)
 }
 
 /* Derived from security/commoncap.c:cap_capget */
-static int apparmor_capget(struct task_struct *target, kernel_cap_t *effective,
+static int apparmor_capget(const struct task_struct *target, kernel_cap_t *effective,
                           kernel_cap_t *inheritable, kernel_cap_t *permitted)
 {
        struct aa_label *label;
@@ -176,7 +176,6 @@ static int apparmor_capget(struct task_struct *target, kernel_cap_t *effective,
        }
        rcu_read_unlock();
        aa_put_label(label);
-
        return 0;
 }
 
diff --git a/security/commoncap.c b/security/commoncap.c
index ab5742ab4362..bc0521104197 100644
--- a/security/commoncap.c
+++ b/security/commoncap.c
@@ -197,7 +197,7 @@ int cap_ptrace_traceme(struct task_struct *parent)
  * This function retrieves the capabilities of the nominated task and returns
  * them to the caller.
  */
-int cap_capget(struct task_struct *target, kernel_cap_t *effective,
+int cap_capget(const struct task_struct *target, kernel_cap_t *effective,
               kernel_cap_t *inheritable, kernel_cap_t *permitted)
 {
        const struct cred *cred;
diff --git a/security/security.c b/security/security.c
index ee4f1cc4902e..fe5a208a62f6 100644
--- a/security/security.c
+++ b/security/security.c
@@ -893,7 +893,7 @@ int security_ptrace_traceme(struct task_struct *parent)
  *
  * Return: Returns 0 if the capability sets were successfully obtained.
  */
-int security_capget(struct task_struct *target,
+int security_capget(const struct task_struct *target,
                    kernel_cap_t *effective,
                    kernel_cap_t *inheritable,
                    kernel_cap_t *permitted)
diff --git a/security/selinux/hooks.c b/security/selinux/hooks.c
index 79b4890e9936..ff42d49f1b41 100644
--- a/security/selinux/hooks.c
+++ b/security/selinux/hooks.c
@@ -2056,7 +2056,7 @@ static int selinux_ptrace_traceme(struct task_struct *parent)
                            SECCLASS_PROCESS, PROCESS__PTRACE, NULL);
 }
 
-static int selinux_capget(struct task_struct *target, kernel_cap_t *effective,
+static int selinux_capget(const struct task_struct *target, kernel_cap_t *effective,
                          kernel_cap_t *inheritable, kernel_cap_t *permitted)
 {
        return avc_has_perm(current_sid(), task_sid_obj(target),
```

