* https://git.kernel.org/pub/scm/linux/kernel/git/pcmoore/lsm.git

Can base your patch against the "next" branch in the above tree for lsm.



* Explore **credential hooks** step by step and maintain a log

**Example**: cred_alloc_blan, cred_free, cred_transfer, cred_prepare 

These might be a good place to start for the "credential" hooks:

`% grep " * security_" security/security.c | grep "_cred"`

* Write blogs and share draft with Zahra and Paul



