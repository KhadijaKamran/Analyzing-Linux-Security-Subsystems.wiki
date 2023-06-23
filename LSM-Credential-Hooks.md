# What are credential hooks?

* Credential hooks in Linux refer to mechanisms or functions within the Linux Kernel that allow for the management and manipulation of credentials associated with processes, threads, and other system objects. Credentials in Linux represent the security attributes and privileges assigned to a particular entity, such as a user or a process. These credentials determine the access rights and permissions of the entity when interacting with system resources.

   The credential hooks provide a way to access, modify, or override the credentials associated with various objects in the system. They allow for fine-grained control over security checks and access control decisions based on the credentials of the entities involved. 

* Tried reading from this link but did not understand much:
  https://www.kernel.org/doc/html/latest/security/credentials.html

# security_cred_alloc_blank()
* Allocate the min memory to allow cred_transfer
if -1 is true

Looking for regex (* _security) to find how grep commands work
`grep "security_" security/security.c | grep "_cred"`

# security_capget(...) 

function we see the following function declaration:

int security_capget(struct task_struct *target, kernel_cap_t *effective, kernel_cap_t *inheritable, kernel_cap_t *permitted);

... and if we read the comment block in security/security.c where the function is defined we see the following:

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

... which makes me believe that the first parameter to the function "target" is queried for the capabilities of the task and the different capability sets are returned to the LSM hook caller in the "effective", "inheritable", and "permitted" arguments.  However, let's check to make sure that is what is really happening.

If we look at the LSM hook definition in security/security.c we call that it calls the "capget" hook of each LSM that registers a hook implementation for that LSM hook.  We know this because the first argument to the "call_int_hook(...)" call made in security_capget() is the name of the hook:

`int security_capget(...)`
`{`
      `return call_int_hook(capget, 0, target,effective, inheritable, permitted);`
`}`

Now that we know we are looking for LSMs which registered a "capget" hook, let's search through the code using "grep" and "find".  We know that a LSM must use the LSM_HOOK_INIT(...) macro to register a hook implementation, so let's use this command line to see what we can find:

`grep "LSM_HOOK_INIT" $(find security/ -type f) | grep "capget"`

security/apparmor/lsm.c:        LSM_HOOK_INIT(capget, apparmor_capget),
security/selinux/hooks.c:       LSM_HOOK_INIT(capget, selinux_capget),
security/commoncap.c:   LSM_HOOK_INIT(capget, cap_capget),


... the results show three LSMs which registrer implementations for the "capget" hook: AppArmor, SELinux, and the normal capability code (security/commoncap.c).  Let's look at the capability code's implementation, which we now know is defined as "cap_capget()" based on the second argument in the LSM_HOOK_INIT() macro.  Looking at the function we see the following:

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

... and it looks like our initial theory of the "effective", "inheritable", and "permitted" arguments returning the capability information of the "target" task is correct.  This means that we can't mark "effective", "inheritable", or "permitted" as "const" since they are changing, but we may be able to mark the first argument "target" as "const" since we shouldn't be changing it in the LSM hook.  The next step would be to make the change and recompile the kernel to ensure that there wasn't a const/non-const mismatch in the changes, and keep updating the kernel until either all of the compilation problems have been resolved, or we run into an issue that prevents us from marking the first argument as "const".


