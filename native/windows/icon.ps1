# Convert the existing project artwork into a multi-size Windows icon.
Add-Type -AssemblyName System.Drawing
$source=[Drawing.Image]::FromFile("$PSScriptRoot\..\..\docs\harbor.png")
$writer=[IO.BinaryWriter]::new([IO.File]::Create("$PSScriptRoot\HarborWing.ico"))
$sizes=16,24,32,48,64,128,256
$writer.Write([uint16]0)
$writer.Write([uint16]1)
$writer.Write([uint16]$sizes.Count)
$offset=6+16*$sizes.Count
$frames=[System.Collections.Generic.List[byte[]]]::new()
foreach($size in $sizes){
    $bitmap=[Drawing.Bitmap]::new($source,$size,$size)
    $stream=[IO.MemoryStream]::new()
    $bitmap.Save($stream,[Drawing.Imaging.ImageFormat]::Png)
    $frames.Add($stream.ToArray())
    $writer.Write([byte]($size%256))
    $writer.Write([byte]($size%256))
    $writer.Write([uint16]0)
    $writer.Write([uint16]1)
    $writer.Write([uint16]32)
    $writer.Write([int]$stream.Length)
    $writer.Write([int]$offset)
    $offset+=$stream.Length
    $bitmap.Dispose()
    $stream.Dispose()
}
foreach($frame in $frames){$writer.Write($frame)}
$writer.Dispose()
$source.Dispose()
