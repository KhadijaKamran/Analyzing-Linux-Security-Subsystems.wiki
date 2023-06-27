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
