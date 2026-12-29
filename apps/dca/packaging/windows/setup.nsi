Unicode true
Name "Palladium"
OutFile "${OUTPUT}"
InstallDir "$PROGRAMFILES64\Palladium"
RequestExecutionLevel admin
Icon "${ICON}"
UninstallIcon "${ICON}"
SetCompressor /SOLID lzma

Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Var Stage
Var Reservation
Var Result
Var Failure

# NSIS ships a 32-bit launcher. Sysnative runs the controller outside WOW64 redirection.
!define POWERSHELL "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"

!macro Fail code message
  DetailPrint "${message}"
  IfSilent +2
  MessageBox MB_OK|MB_ICONSTOP "${message}"
  SetErrorLevel ${code}
  Quit
!macroend

!macro PrepareStage
  SetOutPath "$SYSDIR"
  # Check the native Program Files path before extracting any executable code. Allow
  # only system principals to create entries there or replace any ancestor.
  ClearErrors
  ExecWait `"${POWERSHELL}" -NoProfile -NonInteractive -WindowStyle Hidden -Command "$$ErrorActionPreference='Stop';try{$$p=[IO.DirectoryInfo]::new([Environment]::GetFolderPath('ProgramFiles'));if($$p.FullName.IndexOf([char]39)-ge 0-or [int][IO.DriveInfo]::new($$p.Root.FullName).DriveType-ne 3){exit 11};$$m=0x500d0046;while($$p){$$a=[Security.AccessControl.RawSecurityDescriptor]::new($$p.GetAccessControl().GetSecurityDescriptorBinaryForm(),0);$$s=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464');if(([int]$$p.Attributes-band 1024)-or $$a.Owner.Value-notin $$s-or !$$a.DiscretionaryAcl.Count){exit 12};foreach($$e in $$a.DiscretionaryAcl){if(([int]$$e.AceFlags-band 8)-or [int]$$e.AceType-eq 1){continue};if([int]$$e.AceType-ne 0-or (($$e.AccessMask-band $$m)-and $$e.SecurityIdentifier.Value-notin $$s)){exit 13}};$$p=$$p.Parent;$$m=0x500d0040};exit 0}catch{Write-Output $$_.InvocationInfo.OffsetInLine $$_.Exception.Message;exit 14}"` $Result
  IfErrors preflight_launch_failed
  StrCmp $Result 0 0 preflight_failed
  ClearErrors
  GetTempFileName $Reservation "$PROGRAMFILES64"
  IfErrors stage_reservation_failed
  StrCpy $Stage "$Reservation.palladium-setup"
  # Apply an explicit owner and DACL instead of inheriting the caller's default ownership.
  ExecWait `"${POWERSHELL}" -NoProfile -NonInteractive -WindowStyle Hidden -Command "$$ErrorActionPreference='Stop';if([IO.Directory]::Exists('$Stage')){exit 1};$$d=[Security.AccessControl.DirectorySecurity]::new();$$d.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)');[IO.Directory]::CreateDirectory('$Stage',$$d).FullName"` $Result
  IfErrors stage_provision_failed
  StrCmp $Result 0 0 stage_provision_failed
  Delete "$Reservation"
  IfErrors stage_provision_failed
  SetOutPath "$Stage"
  IfErrors stage_provision_failed
  Goto stage_prepared
preflight_launch_failed:
  !insertmacro Fail 10 'Palladium could not start the native Windows PowerShell preflight.'
preflight_failed:
  !insertmacro Fail $Result 'Palladium could not verify native Program Files (code $Result).'
stage_reservation_failed:
  !insertmacro Fail 15 'Palladium could not reserve a staging name in Program Files.'
stage_provision_failed:
  Delete "$Reservation"
  !insertmacro Fail 16 'Palladium could not create or enter its protected staging folder.'
stage_prepared:
!macroend

!macro RemoveStagedFiles
  Delete "$Stage\manage.ps1"
  Delete "$Stage\palladium.exe"
  Delete "$Stage\palladium-firewalld.exe"
  Delete "$Stage\palladium-uninstall.exe"
  Delete "$Stage\Palladium.lnk"
!macroend

!macro Finish action
  SetOutPath "$SYSDIR"
  ClearErrors
  ExecWait '"${POWERSHELL}" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$Stage\manage.ps1" -Action ${action} -Version "${VERSION}"' $Result
  IfErrors manager_launch_failed
  StrCmp $Result 0 clean_stage
  StrCmp $Result 20 read_failure
  StrCmp $Result 21 read_failure
  StrCmp $Result 22 recovery_failed
  !insertmacro Fail 23 'Palladium setup stopped unexpectedly. Any recovery files are in $Stage.'
manager_launch_failed:
  !insertmacro RemoveStagedFiles
  RMDir "$Stage"
  !insertmacro Fail 19 'Palladium could not start its installation controller.'
read_failure:
  StrCpy $Failure 'Palladium setup failed. Details are in $Stage.'
  ClearErrors
  FileOpen $0 "$Stage\failure.txt" r
  IfErrors +3
  FileReadUTF16LE $0 $Failure
  FileClose $0
  !insertmacro RemoveStagedFiles
  !insertmacro Fail $Result "$Failure"
recovery_failed:
  !insertmacro Fail 22 'Palladium setup needs attention. Details and any recovery files are in $Stage.'
clean_stage:
  !insertmacro RemoveStagedFiles
  RMDir "$Stage"
!macroend

Section
  !insertmacro PrepareStage
  ClearErrors
  File /oname=manage.ps1 "${MANAGER}"
  File /oname=palladium.exe "${DESKTOP}"
  File /oname=palladium-firewalld.exe "${FIREWALL}"
  WriteUninstaller "$Stage\palladium-uninstall.exe"
  IfErrors 0 staged
  !insertmacro Fail 18 'Palladium could not stage the installer files.'
staged:
  !insertmacro Finish install
SectionEnd

Section "Uninstall"
  !insertmacro PrepareStage
  ClearErrors
  File /oname=manage.ps1 "${MANAGER}"
  IfErrors 0 staged
  !insertmacro Fail 18 'Palladium could not stage the uninstaller files.'
staged:
  !insertmacro Finish uninstall
SectionEnd
