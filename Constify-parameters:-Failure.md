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
## security_sb_delete()
```
In file included from ./include/linux/dcache.h:10,
                 from security/landlock/fs.c:14:
./include/linux/spinlock.h:388:53: note: expected ‘spinlock_t *’ {aka ‘struct spinlock *’} but argument is of type ‘const spinlock_t *’ {aka ‘const struct spinlock *’}
  388 | static __always_inline void spin_unlock(spinlock_t *lock)
      |                                         ~~~~~~~~~~~~^~~~
security/landlock/fs.c:1017:35: warning: passing argument 1 of ‘spin_lock’ discards ‘const’ qualifier from pointer target type [-Wdiscarded-qualifiers]
 1017 |                         spin_lock(&sb->s_inode_list_lock);
      |                                   ^~~~~~~~~~~~~~~~~~~~~~
In file included from ./include/linux/dcache.h:10,
                 from security/landlock/fs.c:14:
./include/linux/spinlock.h:348:51: note: expected ‘spinlock_t *’ {aka ‘struct spinlock *’} but argument is of type ‘const spinlock_t *’ {aka ‘const struct spinlock *’}
  348 | static __always_inline void spin_lock(spinlock_t *lock)
      |                                       ~~~~~~~~~~~~^~~~
security/landlock/fs.c:1021:21: warning: passing argument 1 of ‘spin_unlock’ discards ‘const’ qualifier from pointer target type [-Wdiscarded-qualifiers]
 1021 |         spin_unlock(&sb->s_inode_list_lock);
```
## security_sb_free()

## security_sb_eat_lsm_opts()
```
security/selinux/hooks.c:2527:22: warning: initialization discards ‘const’ qualifier from pointer target type [-Wdiscarded-qualifiers]
 2527 |         char *from = options;
      |                      ^~~~~~~
security/selinux/hooks.c:2528:20: warning: initialization discards ‘const’ qualifier from pointer target type [-Wdiscarded-qualifiers]
 2528 |         char *to = options;
```

## security_sb_mnt_opts_compat()
```
security/selinux/hooks.c: In function ‘selinux_add_opt’:
security/selinux/hooks.c:944:41: warning: initialization discards ‘const’ qualifier from pointer target type [-Wdiscarded-qualifiers]
  944 |         struct selinux_mnt_opts *opts = *mnt_opts;
```
## security_sb_remount()
```
security/selinux/hooks.c: In function ‘selinux_sb_remount’:
security/selinux/hooks.c:2633:41: warning: initialization discards ‘const’ qualifier from pointer target type [-Wdiscarded-qualifiers]
 2633 |         struct selinux_mnt_opts *opts = mnt_opts;
```

