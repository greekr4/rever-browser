# What a step needs to start Rever, press its keys and take pictures of its window.
# `$out` is the folder of the proof.
Add-Type -AssemblyName System.Drawing
Add-Type -Namespace Win -Name Api -MemberDefinition @'
public struct Rect { public int Left, Top, Right, Bottom; }
[DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr window, out Rect rect);
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr window);
[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
[DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
[DllImport("user32.dll")] public static extern void mouse_event(uint flags, int x, int y, uint data, IntPtr extra);
[DllImport("user32.dll")] public static extern void keybd_event(byte key, byte scan, uint flags, IntPtr extra);
[DllImport("user32.dll")] public static extern uint MapVirtualKey(uint key, uint how);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr LoadKeyboardLayout(string name, uint flags);
[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr window, uint message, IntPtr w, IntPtr l);
'@

function Get-Window { $rever.Refresh(); $rever.MainWindowHandle }

function Shoot($name) {
  $window = Get-Window
  "window $window, title '$($rever.MainWindowTitle)', memory $([int]($rever.WorkingSet64 / 1MB)) MB, processor time $([int]$rever.TotalProcessorTime.TotalSeconds) s"
  $null = [Win.Api]::SetForegroundWindow($window)
  Start-Sleep 1
  $rect = New-Object Win.Api+Rect
  $null = [Win.Api]::GetWindowRect($window, [ref]$rect)
  $wide = $rect.Right - $rect.Left; $high = $rect.Bottom - $rect.Top
  if ($wide -le 0) { $rect.Left = 0; $rect.Top = 0; $wide = 1920; $high = 1080 }
  $picture = New-Object Drawing.Bitmap $wide, $high
  [Drawing.Graphics]::FromImage($picture).CopyFromScreen($rect.Left, $rect.Top, 0, 0, $picture.Size)
  $picture.Save("$out\$name.png")
  "$name.png is $wide x $high"
}

# Presses the keys one after the other, then lets them go. 0xA5 is AltGr.
function Press([byte[]]$keys) {
  foreach ($key in $keys) {
    [Win.Api]::keybd_event($key, [Win.Api]::MapVirtualKey($key, 0), [uint32]($key -eq 0xA5), 0)
    Start-Sleep -Milliseconds 40
  }
  [array]::Reverse($keys)
  foreach ($key in $keys) {
    [Win.Api]::keybd_event($key, [Win.Api]::MapVirtualKey($key, 0), 2 + [uint32]($key -eq 0xA5), 0)
    Start-Sleep -Milliseconds 40
  }
  Start-Sleep -Milliseconds 400
}

# Letters and digits, one key each.
function Type-Text($text) { foreach ($letter in $text.ToUpper().ToCharArray()) { Press @([byte]$letter) } }

# A click on a place of the window.
function Click($x, $y) {
  $null = [Win.Api]::SetCursorPos($x, $y)
  Start-Sleep -Milliseconds 200
  foreach ($flag in 2, 4) { [Win.Api]::mouse_event($flag, 0, 0, 0, 0); Start-Sleep -Milliseconds 60 }
  Start-Sleep 1
}

function Get-Rect {
  $rect = New-Object Win.Api+Rect
  $null = [Win.Api]::GetWindowRect((Get-Window), [ref]$rect)
  $rect
}

function Click-Middle { $rect = Get-Rect; Click (($rect.Left + $rect.Right) / 2) (($rect.Top + $rect.Bottom) / 2) }

# The field for a message to the agent, at the lower right.
function Click-Chat { $rect = Get-Rect; Click ($rect.Right - 200) ($rect.Bottom - 90) }

function Wait-Window($seconds) {
  for ($i = 0; $i -lt $seconds -and -not $rever.HasExited -and -not (Get-Window).ToInt64(); $i++) { Start-Sleep 1 }
  Start-Sleep 5
  $null = [Win.Api]::SetForegroundWindow((Get-Window))
  Start-Sleep 1
}
