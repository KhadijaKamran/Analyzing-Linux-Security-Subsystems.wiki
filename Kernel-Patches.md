### lsm: constify the 'file' parameter in security_binder_transfer_file()
https://git.kernel.org/pub/scm/linux/kernel/git/pcmoore/lsm.git/commit/?h=next&id=8e4672d6f902d5c4db1e87e8aa9f530149d85bc6

### lsm: constify the 'target' parameter in security_capget()
https://git.kernel.org/pub/scm/linux/kernel/git/pcmoore/lsm.git/commit/?h=next&id=6672efbb685f7c9c9df005beb839e1942fd6b34e

### lsm: add comment block for security_sk_classify_flow LSM hook
https://git.kernel.org/pub/scm/linux/kernel/git/pcmoore/lsm.git/commit/?h=next&id=bd1f5934e460eb11f42278fe8450a87d64bf70f5

## Contribution Period

### Contribution #1: started April 1, 2023, merged April 5, 2023
https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=85f76d9301ff439ef2c11ce0f854468285133f0e

staging: rtl8192e: avoid CamelCase <dot11RSNAStatsCCMPDecryptErrors>

### Contribution #2: started April 1, 2023, merged April 5, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=f60fc1311bcc7601750ec38bb215d6202c1c9461

staging: rtl8192e: avoid CamelCase <dot11RSNAStatsCCMPReplays>

### Contribution #3: started April 1, 2023, merged April 5, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=73749c7fb4ab99eb9930ed400ce56eb18a077983

staging: rtl8192e: avoid CamelCase <dot11RSNAStatsCCMPFormatErrors>

### Contribution #4: started April 1, 2023, merged April 5, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=7cf3f17b58e20c8a3b9266b8aa205cafb2e10d3c

staging: rtl8192e: fix alignment to match open parenthesis

### Contribution #5: started April 1, 2023, merged April 5, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=f395d3f9d2d08a8b312eab72b9094f4f9cb72636

staging: rtl8192e: remove extra blank lines in rtllib_crypt_ccmp.c

### Contribution #6: started March 24, 2023, merged March 28, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=a430e7757debd2c0ac096a808e4363eace287773

staging: rtl8192u: remove commented out code

This patch removes the commented code and is PATCH 2/4 of a patchset that cleans up comments in file r8192U_dm.c

From this patchset, I learned to reorder commits to make the churn less. For instance, I have learned that when making changes to a comment that will be deleted in the subsequent commit, it is preferable to delete the comment first before implementing the changes.

### Contribution #7: started March 23, 2023, merged March 25, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=6ca4e57aade709dd4d918c4d385330fcd0b08b11

staging: rtl8192e: add blank lines after declarations

This patch added blank lines after declarations and is PATCH 2/4 of a patchset that tries to fix several cleanup issues in the module staging/rtl8192e in file rtllib_rx.c

I learned that it is necessary to add blank lines after declarations in order to adhere to the Linux kernel coding-style guidelines.

I have also gained an understanding that a RESEND patch is typically used to indicate that the previous patch was perfect, but an interruption occurred during the process. On the other hand, a REVISION patch is sent when changes have been made to the original patch. And it is essential to always provide a clear history of why the patches are being resent or revised.

### Contribution #8: started March 23, 2023, merged March 25, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=336af4bb239a7c95657e6e83784cf3e5e4a44c3e

staging: rtl8192e: remove extra blank lines

This patch removed several extra blank lines and is PATCH 1/4 of a patchset that tries to fix several cleanup issues in the module staging/rtl8192e in file rtllib_rx.c

This patchset went through 5 revisions and it has helped me gain familiarity with the process of sending patches in the form of patchsets. Through creating multiple commits, I have learned how to generate several patches, number them accordingly, and attach a cover-letter along with them. I have also learned to compose a cover-letter, which includes mentioning any changes made to the patchset versions. In addition, I have acquired knowledge on how to email the patchset and version them correctly.

### Contribution #9: started March 22, 2023, merged March 25, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=bb75546bb630d2fccd39dfcf691a9cb73cfbc7d9

staging: most: fix line ending with '(' in dim2/

This patch addresses an issue identified by checkpatch that a line should not end with '('. To resolve this issue, I moved the first parameter to the function call line and aligned the remaining parameters to the opening parenthesis.

Through this patch, I learned the importance of adhering to the Linux Kernel coding-style. I learned that according to the coding-style the preferred line limit is 80 columns. If a statement exceeds this limit, it should be broken into logical chunks to ensure maximum readability, unless doing so would negatively impact the clarity of the code. Additionally, I learned from the coding-style that it is standard practice to align descendants to a function open parenthesis.

During the three revisions of this patch, I understood that two patches cannot have same names. Naming patches in a clear and unique manner is crucial to prevent confusion among reviewers and contributors.

Additionally, I learned that it is important to provide clear and concise explanations when re-sending patches or sending revisions. By explaining why a new patch has been sent, contributors can avoid creating unnecessary confusion for reviewers and ensure that any changes or updates are understood and correctly implemented.

### Contribution #10: started March 22, 2023, merged March 25, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=c35cc254f34503a53d58560367a1eb4ac0a430cc

staging: most: fix line ending with '(' in video/

This patch addresses an issue identified by checkpatch that a line should not end with '('.

Through this patch, I learned the importance of adhering to the Linux Kernel coding-style. I learned that according to the coding-style the preferred line limit is 80 columns. If a statement exceeds this limit, it should be broken into logical chunks to ensure maximum readability, unless doing so would negatively impact the clarity of the code.

During the two revisions of this patch, I understood that two patches cannot have same names. Naming patches in a clear and unique manner is crucial to prevent confusion among reviewers and contributors.

### Contribution #11: started March 20, 2023, merged March 22, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=ba32601bdb189c13e5fab0f060d67a46805d6e5f

staging: greybus: fix line ending with '('

This patch addresses an issue identified by checkpatch that a line should not end with '('. To resolve this issue, I moved the first parameter to the function call line and aligned the remaining parameters to the opening parenthesis.

Through this patch, I learned the importance of adhering to the Linux Kernel coding-style. I learned that according to the coding-style the preferred line limit is 80 columns. If a statement exceeds this limit, it should be broken into logical chunks to ensure maximum readability, unless doing so would negatively impact the clarity of the code. Additionally, I learned from the coding-style that it is standard practice to align descendants to a function open parenthesis.

### Contribution #12: started March 7, 2023, merged March 17, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=752cbd8f191678e86aa754f795546b7f06b7f171

staging: axis-fifo: initialize timeouts in init only

After undergoing eight revisions, this patch evolved from a simple alignment correction to initializing module parameters in the init() function call. Throughout this process, I gained a comprehensive understanding of the Linux Kernel contribution flow, including how to set up and configure tools like vim and mutt. I also became familiar with using the git rebase command and learned that for each revision, a change log must be provided below the "---" line. Additionally, I gained an understanding of the importance of using imperative language in the subject and description of patches.

I also gained hands-on experience in modifying drivers, recompiling them, and installing them. During this process, I learned about driver dependencies and how to enable them from the .config file. I also learned the importance of testing patches before submitting them, using tools like checkpatch.pl and maintainers.pl scripts. Finally, I learned about specific permissions granted to the two module parameters (0444) discussed in this patch.

Since this was my first patch, it provided me with a lot of knowledge regarding Linux Kernel contribution flow, patch submission, using various tools and scripts, and also helped me improve my confidence and communication by discussing technical issues of outreachy mailing list.
Contribution #13: started March 28, 2023, merged March 28, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=0cda003f1d9e662e55660c657e37f6f1e66437b6

staging: rtl8192e: fix unbalanced braces around else

checkpatch reports issues if `if/else` braces are not balanced. This patch adds braces with else statement to balance them with if.

### Contribution #14: started March 24, 2023, merged March 28, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=63ff870ce0e54f34c4c7a3b95883c30916801400

staging: rtl8192u: add '*/' on separate line in block comments

This patch fixes the multi-line comments and is PATCH 4/4 of a patchset that cleans up comments in file r8192U_dm.c

With the help of this patch, I have learned to write multi-line comments that adhere to the guidelines suggested by the Linux kernel coding-style.

### Contribution #15: started March 24, 2023, merged March 28, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=ba25552a58b4e463c6716aaa775936bbb66022c5

staging: rtl8192u: add '*' on subsequent lines in block comment

This patch fixes the multi-line comments and is PATCH 3/4 of a patchset that cleans up comments in file r8192U_dm.c

With the help of this patch, I have learned to write multi-line comments that adhere to the guidelines suggested by the Linux kernel coding-style.

### Contribution #16: started March 24, 2023, merged March 28, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=c7177ef36c743923a093d6b0ffd73f1002fc7cd6

staging: rtl8192u: remove change history from comments

This patch removes the change history from the comments and is PATCH 1/4 of a patchset that cleans up comments in file r8192U_dm.c

### Contribution #17: started March 23, 2023, merged March 25, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=6e1ce577876250dbbfa95caaad9e51826f452166

staging: rtl8192e: remove blank lines after '{'

This patch removes unnecessary blank lines after '{'  and is PATCH 4/4 of a patchset that tries to fix several cleanup issues in the module staging/rtl8192e in file rtllib_rx.c

This patch has highlighted the significance of including a clear reason 'why' a patch needs to be merged in the commit log. And, merely addressing a checkpatch warning is insufficient as a valid reason.

I also learned to get help from `git log --oneline | grep "checkpatch_cleanup"` command to check how the predecessors have written their logs for such checkpatch cleanups.

### Contribution #18: started March 23, 2023, merged March 25, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=2ac74cf1fc0508486d5fb7d88d24eae924eae6e9

staging: rtl8192e: add spaces around binary operators

This patch added spaces around binary operators and is PATCH 3/4 of a patchset that tries to fix several cleanup issues in the module staging/rtl8192e in file rtllib_rx.c

This patch has provided me with knowledge that the Linux kernel coding-style recommends using a single space around most binary and ternary operators, while no space should be used after unary operators.

### Contribution #19: started March 22, 2023, merged March 25, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=d24927f43b9f3f3994ddf075caee531391c56559

staging: ks7010: fix line ending with '('

This patch addresses an issue identified by checkpatch that a line should not end with '('. To resolve this issue, I moved the first parameter to the function call line and aligned the remaining parameters to the opening parenthesis.

Through this patch, I learned the importance of adhering to the Linux Kernel coding-style. I learned that according to the coding-style the preferred line limit is 80 columns. If a statement exceeds this limit, it should be broken into logical chunks to ensure maximum readability, unless doing so would negatively impact the clarity of the code. Additionally, I learned from the coding-style that it is standard practice to align descendants to a function open parenthesis.

### Contribution #20: started March 22, 2023, merged March 25, 2023

https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/staging.git/commit/?h=staging-next&id=1acaceb1a43b86a3a8d340c37444214f4bbf0cdd

staging: most: remove extra blank line

This patch removed an extra blank line that was reported by checkpatch. 

I learned that unnecessary blank lines are discouraged according to the Linux kernel coding style.
