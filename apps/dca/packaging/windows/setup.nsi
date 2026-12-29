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
Var Result
Var Failure

# NSIS ships a 32-bit launcher. Sysnative runs the controller outside WOW64 redirection.
!define POWERSHELL "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"

!macro Fail message
  DetailPrint "${message}"
  IfSilent +2
  MessageBox MB_OK|MB_ICONSTOP "${message}"
  SetErrorLevel 1
  Quit
!macroend

!macro PrepareStage
  SetOutPath "$SYSDIR"
  # Check the native Program Files path before extracting any executable code. Allow
  # only system principals to create entries there or replace any ancestor.
  ClearErrors
  ExecWait `"${POWERSHELL}" -NoProfile -NonInteractive -WindowStyle Hidden -Command "$$ErrorActionPreference='Stop';$$p=[IO.DirectoryInfo][Environment]::GetFolderPath('ProgramFiles');if($$p.FullName.Contains([char]39)-or [IO.DriveInfo]::new($$p.Root.FullName).DriveType-ne 3){exit 1};$$m=0x500d0046;while($$p){$$a=[Security.AccessControl.RawSecurityDescriptor]::new($$p.GetAccessControl().GetSecurityDescriptorBinaryForm(),0);$$s=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464');if(($$p.Attributes-band 1024)-or $$a.Owner.Value-notin $$s-or !$$a.DiscretionaryAcl.Count){exit 1};foreach($$e in $$a.DiscretionaryAcl){if(($$e.AceFlags-band 8)-or $$e.AceType-eq 1){continue};if($$e.AceType-ne 0-or (($$e.AccessMask-band $$m)-and $$e.SecurityIdentifier.Value-notin $$s)){exit 1}};$$p=$$p.Parent;$$m=0x500d0040}"` $Result
  IfErrors stage_unsafe
  StrCmp $Result 0 0 stage_unsafe
  ClearErrors
  GetTempFileName $Stage "$PROGRAMFILES64"
  IfErrors stage_unsafe
  Delete "$Stage"
  IfErrors stage_unsafe
  # Apply an explicit owner and DACL instead of inheriting the caller's default ownership.
  ExecWait `"${POWERSHELL}" -NoProfile -NonInteractive -WindowStyle Hidden -Command "$$ErrorActionPreference='Stop';$$d=[Security.AccessControl.DirectorySecurity]::new();$$d.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)');[IO.Directory]::CreateDirectory('$Stage',$$d).FullName"` $Result
  IfErrors stage_unsafe
  StrCmp $Result 0 0 stage_unsafe
  SetOutPath "$Stage"
  IfErrors stage_unsafe
  Goto stage_prepared
stage_unsafe:
  !insertmacro Fail 'Palladium could not prepare a trusted staging folder in Program Files.'
stage_prepared:
!macroend

!macro Finish action
  SetOutPath "$SYSDIR"
  ClearErrors
  ExecWait '"${POWERSHELL}" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$Stage\manage.ps1" -Action ${action} -Version "${VERSION}"' $Result
  IfErrors run_failed
  StrCmp $Result 0 clean_stage
  StrCpy $Failure 'Palladium setup failed. Close the Palladium window and try again.'
  ClearErrors
  FileOpen $0 "$Stage\failure.txt" r
  IfErrors +3
  FileReadUTF16LE $0 $Failure
  FileClose $0
  StrCmp $Result 2 run_failed clean_stage
run_failed:
  !insertmacro Fail 'Palladium setup needs attention. Details and any recovery files are in $Stage.'
clean_stage:
  Delete "$Stage\failure.txt"
  Delete "$Stage\manage.ps1"
  Delete "$Stage\palladium.exe"
  Delete "$Stage\palladium-firewalld.exe"
  Delete "$Stage\palladium-uninstall.exe"
  Delete "$Stage\Palladium.lnk"
  RMDir "$Stage"
  StrCmp $Result 0 setup_done
  !insertmacro Fail "$Failure"
setup_done:
!macroend

Section
  !insertmacro PrepareStage
  ClearErrors
  File /oname=manage.ps1 "${MANAGER}"
  File /oname=palladium.exe "${DESKTOP}"
  File /oname=palladium-firewalld.exe "${FIREWALL}"
  WriteUninstaller "$Stage\palladium-uninstall.exe"
  IfErrors 0 staged
  !insertmacro Fail 'Palladium could not stage the installer files.'
staged:
  !insertmacro Finish install
SectionEnd

Section "Uninstall"
  !insertmacro PrepareStage
  ClearErrors
  File /oname=manage.ps1 "${MANAGER}"
  IfErrors 0 staged
  !insertmacro Fail 'Palladium could not stage the uninstaller files.'
staged:
  !insertmacro Finish uninstall
SectionEnd
