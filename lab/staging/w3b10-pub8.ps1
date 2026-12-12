$names = 'W3B10-800-v1-ra0','W3B10-800-v1-ra1','W3B10-800-v2-ra0','W3B10-800-v2-ra1','W3B10-n800-v1-ra0','W3B10-n800-v1-ra1','W3B10-n800-v2-ra0','W3B10-n800-v2-ra1'
foreach ($n in $names) { & certutil -config 'CA01\LAB-CA01-CA' -SetCATemplates "+$n" 2>&1 | Select-String 'Adding|failed|denied' | ForEach-Object { Write-Output $_ } }
& certutil -config 'CA01\LAB-CA01-CA' -CATemplates 2>&1 | Select-String 'W3B10-'
