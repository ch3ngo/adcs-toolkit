@{
    RootModule        = 'krarecover.psm1'
    ModuleVersion     = '0.1.0'
    GUID              = 'b6f0b9c2-5f1e-4f3a-9a54-2d5c5a7e7a10'
    Author            = 'chengo'
    Description       = 'AD CS key archival automation: certutil -getkey / -recoverkey orchestration, archived-key enumeration and CN=KRA container audit (T8, H12).'
    PowerShellVersion = '5.1'

    FunctionsToExport = @(
        'Invoke-KraRecover'
        'Get-ArchivedKeyRequests'
        'Get-KraContainer'
        'Get-CaRequestInfo'
        'ConvertFrom-CertutilView'
        'Get-ViewField'
        'Get-AceRights'
        'ConvertTo-KraContainerReport'
        'Compare-KraBaseline'
        'Import-KraCertificate'
        'Remove-KraCertificate'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()

    PrivateData = @{
        PSData = @{
            Tags = @('adcs', 'key-archival', 'kra', 'esc7', 'certutil')
        }
    }
}
