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