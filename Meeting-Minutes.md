#  13-06-2023

* Select the type of hook you want to look at. Filesystem or security or networking. 

* For hooks check the arguments and locks and variable types. Constants especially. Look for any code problems. For constants you can look for passed by reference pointers. Check variable fixes in the C language itself. About memory leaks and buffer sizes.

* Create a GitHub Wiki Page.

* https://github.com/LinuxSecurityModule/kernel/blob/stable-6.4/security/security.c#L1467

* Implement syzcaller

#  20 06 20223

* https://git.kernel.org/pub/scm/linux/kernel/git/pcmoore/lsm.git

Can base your patch against the "next" branch in the above tree for lsm.



* Explore **credential hooks** step by step and maintain a log

**Example**: cred_alloc_blan, cred_free, cred_transfer, cred_prepare 

These might be a good place to start for the "credential" hooks:

`% grep " * security_" security/security.c | grep "_cred"`

* Write blogs and share draft with Zahra and Paul



