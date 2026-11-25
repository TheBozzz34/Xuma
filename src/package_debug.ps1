param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'Work\build_debug04'),
    [string]$ToolsDirectory = $(if ($env:TOOLS) { $env:TOOLS } else { 'D:\edk2\BaseTools\Bin\Win32' })
)

$ErrorActionPreference = 'Stop'
$outputPath = (Resolve-Path -LiteralPath $OutputDirectory).Path
$genSec = Join-Path $ToolsDirectory 'GenSec.exe'
$genFfs = Join-Path $ToolsDirectory 'GenFfs.exe'
foreach ($inputPath in @($genSec, $genFfs, (Join-Path $outputPath 'Dxe.efi'), (Join-Path $outputPath 'Smm.efi'))) {
    if (-not (Test-Path -LiteralPath $inputPath -PathType Leaf)) {
        throw "Required input missing: $inputPath"
    }
}

& $genSec -s EFI_SECTION_PE32 -o "$outputPath\Dxe.pe32sec" "$outputPath\Dxe.efi"
if ($LASTEXITCODE -ne 0) { throw 'DXE PE32 section generation failed' }
& $genFfs -t EFI_FV_FILETYPE_DRIVER -g F71F7F8D-4DDF-4B33-A5AF-6CBFDBF7FCEE -i "$outputPath\Dxe.pe32sec" -o "$outputPath\Dxe.ffs"
if ($LASTEXITCODE -ne 0) { throw 'DXE FFS generation failed' }

[System.IO.File]::WriteAllBytes("$outputPath\true.bin", [byte[]](0x06, 0x08))
& $genSec -s EFI_SECTION_SMM_DEPEX -o "$outputPath\Smm.depex" "$outputPath\true.bin"
if ($LASTEXITCODE -ne 0) { throw 'SMM dependency section generation failed' }
& $genSec -s EFI_SECTION_PE32 -o "$outputPath\Smm.pe32sec" "$outputPath\Smm.efi"
if ($LASTEXITCODE -ne 0) { throw 'SMM PE32 section generation failed' }
& $genFfs -t EFI_FV_FILETYPE_SMM -g BED0FFA2-84C8-4521-B17E-7E0AADFD2F20 -i "$outputPath\Smm.depex" -i "$outputPath\Smm.pe32sec" -o "$outputPath\Smm.ffs"
if ($LASTEXITCODE -ne 0) { throw 'SMM FFS generation failed' }

Get-Item -LiteralPath "$outputPath\Dxe.ffs", "$outputPath\Smm.ffs" |
    Select-Object FullName, Length, LastWriteTime
