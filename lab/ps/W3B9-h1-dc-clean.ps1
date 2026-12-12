# W3B9-h1-dc-clean.ps1 - remove the block-9 test CA certificates from the DC
# stores so the Schannel test runs against the default trust state.
$ErrorActionPreference = 'Continue'
$thumbs = @(
  '7A07AFB746415B4D8249FB6537F16DFB8DDA1E8C',
  '2815B7985D1D21E0E29F7DD25A6DEEFBDA9EC715',
  'F76AA4A75B2BBDB08B14C34C4F3ADEFE9BEF7463',
  'B17D0ADF01CF1F693865EEB399C36154C82F9458'
)
foreach ($t in $thumbs) {
  foreach ($s in 'Root','CA','NTAuth') {
    $r = certutil -delstore $s $t 2>&1 | Out-String
    if ($r -match 'deleted|Deleted') { "removed $t from $s" }
  }
}
"=== NTAuth now ==="
certutil -store -enterprise NTAuth 2>&1 | Select-String -Pattern 'Subject:'
"=== Root count ==="
(certutil -store Root 2>&1 | Select-String -Pattern '^Certificate\[').Count
"=== CA store subjects with ESC ==="
certutil -store CA 2>&1 | Select-String -Pattern 'Subject:.*ESC'
