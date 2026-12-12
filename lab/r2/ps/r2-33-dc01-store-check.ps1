$ErrorActionPreference='Continue'
"== LocalMachine\CA subjects =="
(certutil -store CA 2>&1) | Where-Object { $_ -match 'Subject:|Cert Hash' } | ForEach-Object { $_.Trim() }
"== enterprise NTAuth subjects =="
(certutil -store -enterprise NTAuth 2>&1) | Where-Object { $_ -match 'Subject:|Cert Hash' } | ForEach-Object { $_.Trim() }
"== local NTAuth registry keys =="
(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates') | ForEach-Object { $_.PSChildName }
"RESULT: R2_STORE_CHECK_OK"
