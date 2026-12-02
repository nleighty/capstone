# Render every slide of a .pptx to PNG with the real PowerPoint (COM), for visual QA.
# Usage: powershell.exe -File render.ps1 <deck.pptx (Windows path)> <outdir (Windows path)> [width]
param([string]$deck, [string]$out, [int]$width = 1600)
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $out | Out-Null
Get-ChildItem $out -Filter "slide-*.png" | Remove-Item
$app = New-Object -ComObject PowerPoint.Application
# Open read-only, untitled, without a window, so nothing appears on screen.
$p = $app.Presentations.Open($deck, -1, 0, 0)
$h = [int]($width * $p.PageSetup.SlideHeight / $p.PageSetup.SlideWidth)
foreach ($s in $p.Slides) { $s.Export((Join-Path $out ("slide-{0:D2}.png" -f $s.SlideIndex)), "PNG", $width, $h) }
$n = $p.Slides.Count
$p.Close()
# Quit only if no other presentation is open (never close the user's own work).
if ($app.Presentations.Count -eq 0) { $app.Quit() }
Write-Output "rendered $n slides"
