# security_cred_alloc_blank()
* Allocate the min memory to allow cred_transfer
* Step 1: Call lsm_cred_alloc. 

     if(blob_sizes.lbs_cred == 0) 

         cred.security=NULL_success :) 

     else 

         cred.security=kzalloc() if evaluates to NULL then unsuccessful :(

         else successful :)

  Successful if correctly allocated.

  Now cred.security is filled with null or memory alloc

* Step 2:  
      if Step 1 is successful Job Done :+1: 

      and if not Job Done :-1: 

      call cred_alloc_blank LSM framework hook implementation
* Step 3:
      in cred_alloc_blank hook

      set cred label to NULL
* Step-4:
      if Step 1 is successful Job Done :+1: 

      and if not Job Done :-1:   

      call security_cred_free() credential hook
* Step-5:
      if Step-4 success then return **0** else return **-ENOMEM**