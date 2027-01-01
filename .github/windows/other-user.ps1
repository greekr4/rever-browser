# What another user of this computer reaches of a running Rever. `$open` is a pipe that lets
# everybody in, to show that a refusal is one of Rever's.
param($open, $pipe, $folder)
"this is $(whoami)"
foreach ($name in $open, $pipe) {
  $client = New-Object IO.Pipes.NamedPipeClientStream '.', $name, 'InOut'
  try { $client.Connect(3000); "$name lets this user in" }
  catch { "$name does not: $($_.Exception.GetBaseException().Message)" }
}
foreach ($path in $folder, "$folder\control-endpoint.json") {
  try { $null = Get-Item $path -ErrorAction Stop | Get-Content -ErrorAction Stop; "$path can be read" }
  catch { "$path cannot: $($_.Exception.GetBaseException().Message)" }
}
try { $null = Get-ChildItem $folder -ErrorAction Stop; "$folder can be listed" }
catch { "$folder cannot be listed: $($_.Exception.GetBaseException().Message)" }
