# security_cred_alloc_blank()
* The cred_alloc_blank hook is what I would call a "lifecycle hook" in that it doesn't exist to enforce any access controls, it exists simply to allow the LSMs to perform any memory allocations that may be needed when a new cred structure is created.  This is necessary as memory allocations in the kernel can block, and in some code paths one must not​ block; this hook allows LSMs that need to perform memory allocations for new cred structs the ability to perform the allocation when it is safe to block. - Paul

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


As far as the concept of "blocking" in the kernel is concerned, blocking is the term used for any operation in the kernel where the executing task is effectively paused, and rescheduled, while it waits on a resource.  It is similar to the "spinning" concept where an executing task busy-waits, spinning in place while waiting on a resource; they key difference is that a blocking task will be rescheduled by the kernel so that it doesn't eat CPU cycles, whereas a spinning task will continue to execute and consume CPU cycles.  Generally speaking, neither approach is better or worse than the other, they simply have a different set of advantages and constraints.  One of the more important constraints is that when the currently executing task "owns" a resource which may be causing other tasks to spin while waiting for it, e.g. Linux Kernel spinlocks, the "owning" task should not block without releasing the resource; blocking with the resource held has the potential to kill performance at best, and deadlock the system at the worst.

While there are exceptions[1], memory allocation in the kernel is generally considered to be a blocking operation as the allocation process is very complex and could involve swapping memory to disk, among other things.  The security_cred_alloc_blank(...) LSM hook exists because there are places in the kernel that require the creation of a new cred struct, but are not able to block (see the paragraph above), so those callers in the kernel can instead call the security_cred_alloc_blank(...) hook before​ entering the blocking section of code.  This way if the LSM-specific cred related allocation needs to block it can do so safely.  Does that make more sense?

Regarding the lsm_cred_alloc(...) function, specifically the 'blob_sizes.lbs_cred' line ... that is a helper function to allocate space for the LSMs in the credential struct.  The helper is necessary as there can be multiple LSMs which require space in the cred struct and the only way to ensure that enough memory is allocated is to handle the allocation in the LSM layer itself and not the individual LSMs (each LSM only knows of itself, not any others built into the system).  The "blob_sizes" struct/variable is created when the kernel boots and is populated with LSM-specific information based on which LSMs have been built into the kernel and enabled at boot (see the prepare_lsm(...) and lsm_set_blob_sizes(...) functions); the "lbs_cred" field can be read as "Lsm Blob Size for the CRED struct" which is why it is used in lsm_cred_alloc() to allocate space inside the cred struct.  I know this can be a little confusing, so if you aren't sure about how this works let us know and we'll be happy to explain this some more 🙂

[1] There are ways to allocate memory in the kernel that does not block, but they carry their own restrictions and are more likely to fail that the blocking allocations.