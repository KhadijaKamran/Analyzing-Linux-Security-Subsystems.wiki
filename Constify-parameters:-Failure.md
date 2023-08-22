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
## security_fs_context_dup()
```
security/selinux/hooks.c: In function ‘selinux_fs_context_dup’:
security/selinux/hooks.c:2732:22: error: assignment of member ‘security’ in read-only object
 2732 |         fc->security = kmemdup(src, sizeof(*src), GFP_KERNEL);
```

## security_fs_context_parse_param()
```
security/selinux/hooks.c: In function ‘selinux_add_opt’:
security/selinux/hooks.c:944:41: warning: initialization discards ‘const’ qualifier from pointer target type [-Wdiscarded-qualifiers]
  944 |         struct selinux_mnt_opts *opts = *mnt_opts;
```
## security_sb_alloc()
```
security/security.c: In function ‘lsm_superblock_alloc’:
security/security.c:726:32: error: assignment of member ‘s_security’ in read-only object
  726 |                 sb->s_security = NULL;
      |                                ^
security/security.c:730:24: error: assignment of member ‘s_security’ in read-only object
  730 |         sb->s_security = kzalloc(blob_sizes.lbs_superblock, GFP_KERNEL);
      |                        ^
security/security.c: In function ‘security_sb_free’:
security/security.c:1232:24: error: assignment of member ‘s_security’ in read-only object
 1232 |         sb->s_security = NULL;
```
