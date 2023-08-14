## security_ptrace_access_check()
```
/**
 * security_ptrace_access_check() - Check if tracing is allowed
 * @child: target process
 * @mode: PTRACE_MODE flags
 *
 * Check permission before allowing the current process to trace the @child
 * process.  Security modules may also want to perform a process tracing check
 * during an execve in the set_security or apply_creds hooks of tracing check
 * during an execve in the bprm_set_creds hook of binprm_security_ops if the
 * process is being traced and its security attributes would be changed by the
 * execve.
 *
 * Return: Returns 0 if permission is granted.
 */
int security_ptrace_access_check(struct task_struct *child, unsigned int mode)
{
	return call_int_hook(ptrace_access_check, 0, child, mode);
}
```
### task_struct child parameter

* Commoncap
```
child_cred = __task_cred(child);

#define __task_cred(task)	\
	rcu_dereference((task)->real_cred)

child_cred->user_ns
child_cred->cap_permitted
child_cred->user_ns

```
* Apparmor
```
tracee = aa_get_task_label(child);
aa_put_label(tracee);
```

* landlock
```
task_ptrace(parent, current);
|
task_is_scoped(parent, child)

```

* selinux
```
task_sid_obj(child)
```

* smack
```
skp = smk_of_task_struct_obj(ctp);
|
task_cred(child)
```

* yama
```
skp = smk_of_task_struct_obj(ctp);
|
task_cred(child)
```

## security_capable()
```

/**
 * security_capable() - Check if a process has the necessary capability
 * @cred: credentials to examine
 * @ns: user namespace
 * @cap: capability requested
 * @opts: capability check options
 *
 * Check whether the @tsk process has the @cap capability in the indicated
 * credentials.  @cap contains the capability <include/linux/capability.h>.
 * @opts contains options for the capable check <include/linux/security.h>.
 *
 * Return: Returns 0 if the capability is granted.
 */
int security_capable(const struct cred *cred,
		     struct user_namespace *ns,
		     int cap,
		     unsigned int opts)
{
	return call_int_hook(capable, 0, cred, ns, cap, opts);
}
```
### struct user_namespace *ns parameter

* Commoncap
```
ns->level
ns->parent
ns->owner
```
* Apparmor
```
not used in the code...?
static int apparmor_capable(const struct cred *cred, struct user_namespace *ns,
			    int cap, unsigned int opts)
{
	struct aa_label *label;
	int error = 0;

	label = aa_get_newest_cred_label(cred);
	if (!unconfined(label))
		error = aa_capable(label, cap, opts);
	aa_put_label(label);

	return error;
}
```
* safesetid
```
not used ...?
```
* selinux
```
cred_has_capability(cred, cap, opts, ns == &init_user_ns)
```

## security_quotactl()
```
/**
 * security_quotactl() - Check if a quotactl() syscall is allowed for this fs
 * @cmds: commands
 * @type: type
 * @id: id
 * @sb: filesystem
 *
 * Check whether the quotactl syscall is allowed for this @sb.
 *
 * Return: Returns 0 if permission is granted.
 */
int security_quotactl(int cmds, int type, int id, struct super_block *sb)
{
	return call_int_hook(quotactl, 0, cmds, type, id, sb);
}
```
### struct super_block *sb parameter
* SELinux
```
sbsec = selinux_superblock(sb);
|
**superblock->s_security**

sbsec->sid

```
## security_quota_on()
```
/**
 * security_quota_on() - Check if QUOTAON is allowed for a dentry
 * @dentry: dentry
 *
 * Check whether QUOTAON is allowed for @dentry.
 *
 * Return: Returns 0 if permission is granted.
 */
int security_quota_on(struct dentry *dentry)
{
	return call_int_hook(quota_on, 0, dentry);
}
```
### struct dentry *dentry parameter
* SELinux
```
return dentry_has_perm(cred, dentry, FILE__QUOTAON);
|
struct inode *inode = d_backing_inode(dentry);
|
dentry->d_inode

```

## security_vm_enough_memory_mm()
```
/**
 * security_vm_enough_memory_mm() - Check if allocating a new mem map is allowed
 * @mm: mm struct
 * @pages: number of pages
 *
 * Check permissions for allocating a new virtual mapping.  If all LSMs return
 * a positive value, __vm_enough_memory() will be called with cap_sys_admin
 * set. If at least one LSM returns 0 or negative, __vm_enough_memory() will be
 * called with cap_sys_admin cleared.
 *
 * Return: Returns 0 if permission is granted by the LSM infrastructure to the
 *         caller.
 */
int security_vm_enough_memory_mm(struct mm_struct *mm, long pages)
{
	struct security_hook_list *hp;
	int cap_sys_admin = 1;
	int rc;

	/*
	 * The module will respond with a positive value if
	 * it thinks the __vm_enough_memory() call should be
	 * made with the cap_sys_admin set. If all of the modules
	 * agree that it should be set it will. If any module
	 * thinks it should not be set it won't.
	 */
	hlist_for_each_entry(hp, &security_hook_heads.vm_enough_memory, list) {
		rc = hp->hook.vm_enough_memory(mm, pages);
		if (rc <= 0) {
			cap_sys_admin = 0;
			break;
		}
	}
	return __vm_enough_memory(mm, pages, cap_sys_admin);
}

```
### struct mm_struct *mm parameter
* Not calling any other LSM implementations
```
return __vm_enough_memory(mm, pages, cap_sys_admin);
|
mm->total_vm
```
## security_bprm_creds_for_exec
```
/**
 * security_bprm_creds_for_exec() - Prepare the credentials for exec()
 * @bprm: binary program information
 *
 * If the setup in prepare_exec_creds did not setup @bprm->cred->security
 * properly for executing @bprm->file, update the LSM's portion of
 * @bprm->cred->security to be what commit_creds needs to install for the new
 * program.  This hook may also optionally check permissions (e.g. for
 * transitions between security domains).  The hook must set @bprm->secureexec
 * to 1 if AT_SECURE should be set to request libc enable secure mode.  @bprm
 * contains the linux_binprm structure.
 *
 * Return: Returns 0 if the hook is successful and permission is granted.
 */
int security_bprm_creds_for_exec(struct linux_binprm *bprm)
{
	return call_int_hook(bprm_creds_for_exec, 0, bprm);
}
```
### struct linux_binprm *bprm parameter
* being used with 4-5 parameters from struct bprm->filename, bprm->unsafe, bprm-perclear, bprm->cred and also being passed to further functions.


### struct I didn't check: 
* struct file
* struct path
* struct cred


