## security_binder_transfer_file()

```
/**
 * security_binder_transfer_file() - Check if a binder file xfer is allowed
 * @from: sending process
 * @to: receiving process
 * @file: file being transferred
 *
 * Check whether @from is allowed to transfer @file to @to.
 *
 * Return: Returns 0 if permission is granted.
 */
int security_binder_transfer_file(const struct cred *from,
				  const struct cred *to, struct file *file)
{
	return call_int_hook(binder_transfer_file, 0, from, to, file);
}
```
Constify he parameter **file**. SELinux implementation available. **Done**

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
Constify the parameter **child** and **mode**. SELinux, Apparmor, commoncap, smack, yama implementations available.

Only constify **child** not the integer parameter.

* **Problem Found:** If I look into the yama implementation, it calls
ptrace_exception_found() with child and modifies the child parameter. Is
there anything that could be done? Or should I not change the parameter
to const.
###ptrace_exception_found()
```
static int ptracer_exception_found(struct task_struct *tracer,
				   struct task_struct *tracee)
{
	int rc = 0;
	struct ptrace_relation *relation;
	struct task_struct *parent = NULL;
	bool found = false;

	rcu_read_lock();

	/*
	 * If there's already an active tracing relationship, then make an
	 * exception for the sake of other accesses, like process_vm_rw().
	 */
	parent = ptrace_parent(tracee);
	if (parent != NULL && same_thread_group(parent, tracer)) {
		rc = 1;
		goto unlock;
	}

	/* Look for a PR_SET_PTRACER relationship. */
	if (!thread_group_leader(tracee))
		tracee = rcu_dereference(tracee->group_leader);
	list_for_each_entry_rcu(relation, &ptracer_relations, node) {
		if (relation->invalid)
			continue;
		if (relation->tracee == tracee) {
			parent = relation->tracer;
			found = true;
			break;
		}
	}

	if (found && (parent == NULL || task_is_descendant(parent, tracer)))
		rc = 1;

unlock:
	rcu_read_unlock();

	return rc;
}
```
* **Problem Resolved: **
In the case of ptracer_exception_found() the @tracee parameter is only being modified
because the function reuses it as a variable when trying to find the
tracee's task group leader:

```
  if (!thread_group_leader(tracee))
    tracee = rcu_dereference(tracee->group_leader);
```
Lucky for us, we can resolve this by creating a new local variable to
represent the task group leader. The function looks like:
```
static int ptracer_exception_found(struct task_struct *tracer,
				   const struct task_struct *tracee)
{
	int rc = 0;
	struct ptrace_relation *relation;
	struct task_struct *parent = NULL;
	const struct task_struct *leader;
	bool found = false;

	rcu_read_lock();

	/*
	 * If there's already an active tracing relationship, then make an
	 * exception for the sake of other accesses, like process_vm_rw().
	 */
	parent = ptrace_parent(tracee);
	if (parent != NULL && same_thread_group(parent, tracer)) {
		rc = 1;
		goto unlock;
	}

	/* Look for a PR_SET_PTRACER relationship. */
	if (!thread_group_leader(tracee))
		leader = rcu_dereference(tracee->group_leader);
	else
		leader = tracee;
	list_for_each_entry_rcu(relation, &ptracer_relations, node) {
		if (relation->invalid)
			continue;
		if (relation->tracee == leader) {
			parent = relation->tracer;
			found = true;
			break;
		}
	}

	if (found && (parent == NULL || task_is_descendant(parent, tracer)))
		rc = 1;

unlock:
	rcu_read_unlock();

	return rc;
}
```
* **Problem Found:** The yama implementation calls the report_access() function `report_access("attach", child, current);`
It passes the second parameter **child** to the function. 
```
static void report_access(const char *access, const struct task_struct *target,
				struct task_struct *agent)
|
calls
|
assert_spin_locked(&target->alloc_lock); /* for target->comm */
#define assert_spin_locked(lock)	assert_raw_spin_locked(&(lock)->rlock)

get_task_struct(target); refcount_inc(&t->usage);
put_task_struct(target); if (refcount_sub_and_test(nr, &t->usage))
|

```

## security_ptrace_traceme()
```
/**
 * security_ptrace_traceme() - Check if tracing is allowed
 * @parent: tracing process
 *
 * Check that the @parent process has sufficient permission to trace the
 * current process before allowing the current process to present itself to the
 * @parent process for tracing.
 *
 * Return: Returns 0 if permission is granted.
 */
int security_ptrace_traceme(struct task_struct *parent)
{
	return call_int_hook(ptrace_traceme, 0, parent);
}
```
Constify the parameter **parent**. SELinux, Apparmor, commoncap, smack, yama implementations available.

* **Problem Found:** The yama implementation calls the report_access() function `report_access("attach", child, current);`
It passes the third parameter **current** to the function. 
```
static void report_access(const char *access, const struct task_struct *target,
				struct task_struct *agent)
|
calls
|
get_task_comm(agent_comm, agent), agent->pid);


get_task_struct(agent); refcount_inc(&t->usage);
put_task_struct(agent); if (refcount_sub_and_test(nr, &t->usage))
|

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
Constify **ns**, **cap** and **opts**. SELinux, Apparmor, commoncap, yama implementations available.
* **Problem**: const struct user_namespace *ns = targ_ns; -> struct user_namespace *ns = (struct user_namespace *)targ_ns;

### Problem:
Four LSMs register the implementation for the security_capable() LSM hook. commoncap, apparmor, safesetid, selinux. Is safestid also an LSM.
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
constify all parameters. SELinux implementation available.

## security_quota_on()

```
**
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
constify parameter **dentry**. SELinux implementation.

## security_syslog()
```
/**
 * security_syslog() - Check if accessing the kernel message ring is allowed
 * @type: SYSLOG_ACTION_* type
 *
 * Check permission before accessing the kernel message ring or changing
 * logging to the console.  See the syslog(2) manual page for an explanation of
 * the @type values.
 *
 * Return: Return 0 if permission is granted.
 */
int security_syslog(int type)
{
	return call_int_hook(syslog, 0, type);
}
```
constify the parameter **type**. SELinux, smack implementations.
* Should not constify integers