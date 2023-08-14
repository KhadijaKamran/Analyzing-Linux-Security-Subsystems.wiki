#  06-06-2023

* https://security.googleblog.com/2023/05/introducing-new-way-to-buzz-for-ebpf.html
Introducing a new way to buzz for eBPF vulnerabilities

Juan José López Jaimez, Security Researcher and Meador Inge, Security Engineer Today, we are announcing Buzzer , a new eBPF Fuzzing framewor...

* https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=71b547f561247897a0a14f3082730156c0533fed

* kernel/git/torvalds/linux.git - Linux kernel source tree

* As promised, here is a link to my SELinux release notes for Linux
v5.10 which added a tracepoint for SELinux access denials:

* https://www.paul-moore.com/blog/d/2020/12/linux_v510.html

* I also mentioned I would send a pointer to the LSM hook definitions,
you can find the hooks in the "security/security.c" file.  As a
general rule, the LSM hook function names all start with "security_"
(e.g. security_ptrace_traceme(...)) and end up calling into the
individual LSMs (e.g. SELinux, Landlock, etc.) by calling either the
call_int_hook(...) or call_void_hook(...) macros.

* For reference, the comment blocks at the top of each function
definition follow the kernel-doc/kdoc specification which can be found
here:

* https://www.kernel.org/doc/html/latest/doc-guide/kernel-doc.html#function-documentation

#  13-06-2023

* Select the type of hook you want to look at. Filesystem or security or networking. 

* For hooks check the arguments and locks and variable types. Constants especially. Look for any code problems. For constants you can look for passed by reference pointers. Check variable fixes in the C language itself. About memory leaks and buffer sizes.

* Create a GitHub Wiki Page.

* https://github.com/LinuxSecurityModule/kernel/blob/stable-6.4/security/security.c#L1467

* Implement syzcaller

#  20-06-2023

* https://git.kernel.org/pub/scm/linux/kernel/git/pcmoore/lsm.git

Can base your patch against the "next" branch in the above tree for lsm.



* Explore **credential hooks** step by step and maintain a log

**Example**: cred_alloc_blan, cred_free, cred_transfer, cred_prepare 

These might be a good place to start for the "credential" hooks:

`% grep " * security_" security/security.c | grep "_cred"`

* Write blogs and share draft with Zahra and Paul

# 12-07-2023
(Paul not available only Zahra)
* Blog when patch on cred/task LSMs comments, security wise and different LSMs and security critical hooks, missing documents
  * Where are the hooks used in which channels specifically and how many times they are used
  * eg namespaces subsystem
* Check if the hook is not used at many places we can just remove it.
* for security_capget() you can check if the function is working fine by using print statements within the function implementation
* https://youtu.be/KR_3hVG0zEE
* lsm.rst
  * You can add any security assumptions to the rst documentation and add any threads restriction or anything related to security critical functions
  * I can do this for the RST documentation of security subsystems as well like selinux.rst and smack.rst
* Check when the task_struct is being passed because it is not needed in there. Only a few parameters are required from the task_truct so why pass the whole struct. It can cause security issues and give extra privilege eg "cap_safe_nice() in commoncap.c"
  * Add the parameters to documentation and send a patch 
* Specific error values like EPEM (look at the whole list) instead of something generic when returning errors in hooks
* Check for missing documentation

# 24-7-2023
(Zahra not available only Paul)
* Focus on the documentation
* Change the security_capget() parameter to const where called in capability.c 
* current explanation:  "current" is a pointer to the currently executing process or task on a specific CPU core. The "current" pointer allows the kernel to quickly access and modify the state of the currently executing task without having to search through a list of all tasks. When the kernel schedules a different task to run on a CPU core, it updates the "current" pointer to point to the new task's data structure, and when an interrupt occurs, the kernel uses the "current" pointer to identify the interrupted task and handle the interrupt appropriately.

# 31-07-2023
* Talk about career opportunities and discuss your blog and your resume
* Talk about informal chats
* Discuss the project direction,  
  * Add comments in **security/apparmor/lsm.c** OR **security/selinux/hooks.c**
  * the @clone_flags parameter is important to help support controls over kernel namespaces and help support possible new work in this area.
  * we can look at comment block of document patches
  * change description sentences in comments for @ type used

# 07-08-2023
* Discuss constify parameters
* Explanation for acv_acces_perm
* Explanation for the error in git pull origin main
---------------
* We talked about the constify params. I should compile them and then send a patch.
* Paul explained acv_has_perm. We discussed how the permissions in selinux are divided to two parts. object classes(file/processes etc) and the permission themselves. Some permissions dont make sense across classes that is why. There are 32 permissions per object.
* Over privilege in structs. Look for them and document them in GitWiki(exclude cred struct). This struct param can then be explained in the documentation. 
* git rebase can help with conflict https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/addressing-merge-conflicts/resolving-a-merge-conflict-on-github

# 14-08-2023
*



