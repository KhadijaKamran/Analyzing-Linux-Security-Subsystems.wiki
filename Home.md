Welcome to the Analyzing-Linux-Security-Subsystems wiki!
## 15-06-2023
The officially maintained LSM kernel repository on GitHub:

https://github.com/LinuxSecurityModule/kernel


LSM hooks could be found in Security/Security.c file

https://github.com/LinuxSecurityModule/kernel/blob/stable-6.4/security/security.c


## 17-06-2023
https://docs.kernel.org/security/lsm.html

The hooks can be viewed as falling into two major categories: hooks that are used to manage the security fields and hooks that are used to perform access control. Examples of the first category of hooks include the [security_inode_alloc()](https://docs.kernel.org/core-api/kernel-api.html#c.security_inode_alloc) and [security_inode_free()](https://docs.kernel.org/core-api/kernel-api.html#c.security_inode_free) These hooks are used to allocate and free security structures for inode objects. An example of the second category of hooks is the [security_inode_permission()](https://docs.kernel.org/core-api/kernel-api.html#c.security_inode_permission) hook. This hook checks permission when accessing an inode.

## 18-06-2023

int security_inode_alloc(struct [inode](https://docs.kernel.org/core-api/kernel-api.html#c.security_inode_alloc) *inode)[¶](https://docs.kernel.org/core-api/kernel-api.html#c.security_inode_alloc)

https://docs.kernel.org/core-api/kernel-api.html#security-framework

## 22-06-2023 | Thursday
* Wrote a blog
* Read about blogging on Wordpress
* Read about credentials in LSM

## 23-06-2023 | Friday
* Published the blog and posted on social media
* Downloaded the lsm linux kernel and checked next branch. Took hours. 
* Found credential hooks and grep regex and code.
* Sent an email about my credential hooks question

## 24-06-2023 | Saturday
* Understood the hook and documented everything
* Sent an email reply to Paul

## 26-06-2023 | Monday
* Syzkaller make works and its documentation

## 27-06-2023 | Tuesday
* Prepared for the meeting
* Understood Paul's reply
* Developed a better understanding of cred_alloc_blank

## 28-06-2023 | Wednesday 
### Points to discuss in our meeting today
* What are credentials
* Credential Hooks - lsm git cloned and found 10 hooks
* Go through the code step by step
   * is security_ the hook or cred_ the hook 
   * LSM lsm blob size for cred struct
   * cred->security vs cred->label
   * spinning vs blocking
* Syzkaller or dubious ownership error or vcs stamping error
* how can I reconfigure and rename at the same time
* updating my next branch gives nothing
* blog post
* research work

## 04-07-2023| Tuesday
* Write blog x 1 (Anlyzing linux kernel security subsystems)

## 05-07-2023 | Wednesday
* Edited the blog 
* Syzkaller

## 06-07-2023 | Thursday
* Edited the blog and simplified it
* Syzkaller created an issue for the error at configuring the kernel

## 07-07-2023 | Friday
* Published the blog - https://khadija498.wordpress.com/2023/07/07/analyzing-linux-kernel-security-subsystems-a-beginners-guide/
* Change to constant - run and check

## 24-07-2023 | Monday
* checked security_capget() error. still not working

## 08-08-2023 | Tuesday
* fixed conflict in main and origin
* Compile the constify parameters and ask if it is okay to send this patch

## 09-08-2023 | Wednesday
* Career blog and resume.
* Contacted for informal chat and had a chat with Manashwini.


## To do list
* A blog about my career.
* A blog about my informal chat session.
* A blog about outreachy application. Saturday
* A blog about my documentation patches. Monday
* SELinux documentation patches try to write some
* Over privilege struct documentation


