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
* Allocate the min memory to allow cred_transfer
* Step 1: 
     ```
     Call lsm_cred_alloc. 
     if(blob_sizes.lbs_cred == 0) 
         cred.security=NULL_success :) 
     else 
         cred.security=kzalloc() if evaluates to NULL then unsuccessful :(
         else successful :)
     ```

  Successful if correctly allocated.

  Now cred.security is filled with null or memory alloc

* Step 2:  
      
```
      if Step 1 is successful Job Done yayy
      and if not Job Done nayy      
      call cred_alloc_blank LSM framework hook implementation
```

* Step 3:
```
      in cred_alloc_blank hook
      set cred label to NULL
```

* Step-4:
```
      if Step 1 is successful Job Done :+1: 
      and if not Job Done :-1:   
      call security_cred_free() credential hook
```

* Step-5:

      if Step-4 success then return **0** else return **-ENOMEM**
         


## Understand the implementation
### security_cred_alloc_blank()
* https://github.com/LinuxSecurityModule/kernel/blob/stable-6.4/security/security.c#L2865

* The function security_cred_alloc_blank() takes two parameters:

* cred: a pointer to the struct cred object for which the memory allocation is needed.
gfp: the allocation type, specifying the memory allocation flags (e.g., GFP_KERNEL, GFP_ATOMIC) used for the allocation.
The function first calls lsm_cred_alloc(cred, gfp) to allocate the credential blob for the struct cred object. This is the same function we discussed in the previous explanation. It allocates memory for the credential blob, if necessary, and returns 0 on success or -ENOMEM on failure.

* If lsm_cred_alloc() returns a non-zero value (rc), indicating a failure in memory allocation, the function directly returns that value as an error.

* If the credential blob allocation succeeds, the function proceeds to call the call_int_hook(cred_alloc_blank, 0, cred, gfp) function. This function is a generic hook invocation mechanism that invokes the hook named cred_alloc_blank with the provided parameters (cred and gfp). Hooks are a way for the Linux Security Modules (LSM) framework to allow different security modules to extend or modify the behavior of the kernel.

* The call_int_hook() function returns the return value of the invoked hook. If call_int_hook() returns a non-zero value (rc), indicating an error condition, the function jumps to the unlikely(rc) check.

* If rc is non-zero (indicating an error), the function calls security_cred_free(cred) to free the allocated credential blob and any associated resources. This ensures that the struct cred object is cleaned up in case of a failure.

* Finally, the function returns the value of rc, which is either 0 (success) or a negative error value, indicating the result of the hook invocation or the failure during credential blob allocation.

### lsm_cred_alloc()
* https://github.com/LinuxSecurityModule/kernel/blob/stable-6.4/security/security.c#L569
* The function lsm_cred_alloc() takes two parameters:

* cred: a pointer to the struct cred object for which the credential blob needs to be allocated.
* gfp: the allocation type, which specifies the memory allocation flags (e.g., GFP_KERNEL, GFP_ATOMIC) used for the allocation.
* The function first checks if the blob_sizes.lbs_cred value is zero. blob_sizes is a data structure that holds information about the sizes of various security blobs used by LSM modules. If lbs_cred is zero, it means that no credential blob is needed by any LSM module. In this case, the function sets cred->security to NULL and returns 0, indicating successful allocation (since no allocation is actually required).

* If blob_sizes.lbs_cred is not zero, indicating that a credential blob is needed, the function proceeds to allocate memory for the cred->security blob using the kzalloc() function. The kzalloc() function is similar to kmalloc(), but it additionally initializes the allocated memory to zero.

* The size of the allocation is determined by blob_sizes.lbs_cred, which represents the size of the credential blob required by LSM modules.

* If the kzalloc() call succeeds and returns a valid pointer to the allocated memory (i.e., cred->security is not NULL), the function returns 0, indicating successful allocation.

* If the kzalloc() call fails to allocate memory (i.e., cred->security is NULL), the function returns -ENOMEM, indicating a memory allocation failure.


## LSMs which registered cred_alloc_blank hook

* Now that we know we are looking for LSMs which registered a "cred_alloc_blank" hook, let's search through the code using "grep" and "find".  We know that a LSM must use the LSM_HOOK_INIT(...) macro to register a hook implementation, so let's use this command line to see what we can find:
```
  grep "LSM_HOOK_INIT" $(find security/ -type f) | grep "cred_alloc_blank"

  security/apparmor/lsm.c:	LSM_HOOK_INIT(cred_alloc_blank, apparmor_cred_alloc_blank),

  security/smack/smack_lsm.c:	LSM_HOOK_INIT(cred_alloc_blank, smack_cred_alloc_blank)
```

## Apparmor cred_alloc_blank
   
   * security/apparmor/lsm.c

   * allocate the apparmor part of blank credentials
```

      `static int apparmor_cred_alloc_blank(struct cred *cred, gfp_t gfp)`
     
      `{`
	
        `set_cred_label(cred, NULL);`
	
        `return 0;`

      `}`
```

   * The function apparmor_cred_alloc_blank takes two parameters: a pointer to a struct cred object called cred and a gfp_t value called gfp, which represents the allocation flags.

   * The function begins by calling the set_cred_label function, passing cred and NULL as arguments. The purpose of this function is to set the label of the credentials to NULL, effectively clearing any AppArmor-related information associated with the credentials.

   * After setting the credentials label, the function returns 0 to indicate successful allocation of the AppArmor part of the credentials.

## Smack cred_alloc_blank
   * security/smack/smack_lsm.c

     `static int smack_cred_alloc_blank(struct cred *cred, gfp_t gfp)`

     `{`

	     `init_task_smack(smack_cred(cred), NULL, NULL);`

	     `return 0;`

     `}`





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


