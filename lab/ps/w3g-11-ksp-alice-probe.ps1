Write-Host ("user={0} admin={1}" -f [Security.Principal.WindowsIdentity]::GetCurrent().Name, ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))
& C:\ProgramData\MockKSP\bin\ksptest.exe C:\ProgramData\MockKSP\bin\mockksp.dll LAB-CA01-CA 2>&1 | ForEach-Object { $_ }
