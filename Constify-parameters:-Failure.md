## security_bprm_creds_for_exec()
```
security/selinux/hooks.c: In function ‘selinux_bprm_creds_for_exec’:
security/selinux/hooks.c:2336:33: error: assignment of member ‘per_clear’ in read-only object
 2336 |                 bprm->per_clear |= PER_CLEAR_ON_SETID;
      |                                 ^~
security/selinux/hooks.c:2344:34: error: assignment of member ‘secureexec’ in read-only object
 2344 |                 bprm->secureexec |= !!rc;
```

## security_bprm_creds_from_file()              bprm parameter
```
In file included from security/commoncap.c:6:
./include/linux/audit.h:493:61: note: expected ‘struct linux_binprm *’ but argument is of type ‘const struct linux_binprm *’
  493 | static inline int audit_log_bprm_fcaps(struct linux_binprm *bprm,
      |                                        ~~~~~~~~~~~~~~~~~~~~~^~~~
security/commoncap.c:970:34: error: assignment of member ‘secureexec’ in read-only object
  970 |                 bprm->secureexec = 1;
```

## security_bprm_check()
```
security/tomoyo/domain.c: In function ‘tomoyo_find_next_domain’:
security/tomoyo/domain.c:722:18: warning: assignment discards ‘const’ qualifier from pointer target type [-Wdiscarded-qualifiers]
  722 |         ee->bprm = bprm;
      |                  ^
```

