# CinemaCoup
Maxon Install Helper 0day Local Privilege Escalation Vulnerability

Welcome everyone !!!

CinemaCoup is a TOCTOU in the Maxon Install Helper service, the service exposes an IPC named pipe that any authenticated local user can talk to and you can just ask it to run an installer for you. The file is validated before the job gets handed over to the async worker but it is never validated again when the worker actually launches it.

The worker reopens the supplied path and starts the file with CreateProcessAsUserW using the linked elevated token of the console user, so if you win the race and replace the validated file between the signature check and the launch, your file ends up running as an administrator. There is no thumbprint pinning at all, the gate only checks that WinVerifyTrust returns valid and that the signer's simple display name equals "Maxon Computer GmbH", which means any legitimately Maxon-signed binary can be used as bait.

The PoC stages a signed Maxon helper at the target path, fires a burst of install requests through the pipe so a few of them pass the signature gate and get queued, then swaps the staged file with a copy of cmd.exe before the workers reopen it. The workers that already passed the gate launch the replaced file, the rest fail the signature check in the log which is exactly what makes this so funny to look at.

If everything lands, a High integrity administrator shell spawns in the console session. This is not SYSTEM, the installed service uses CreateProcessAsUserW with the console user's linked token instead of the SYSTEM execution path, and an administrator needs to be logged in at the interactive console for the tested elevation path.

The exploit has been tested on Windows 11 x64 with Maxon App / Red Giant 2026.1. It is a race so it can be a hit or miss, but it landed on the first round during testing and the whole swap only takes a few milliseconds. The capture below predates two cosmetic fixes that are now in CinemaCoup.py (the outer wrapper uses /C and success detection reads MainWindowTitle), the elevation proof itself is unchanged.

Round that landed:

```text
[*] service pid: 4416
[*] checkpermissions: status=0 err=None body=b'{\n\t"status" : true\n}'
  [bait] C:\Program Files\Maxon\Services\InstallHelper.exe -> Valid|Maxon Computer GmbH
--- round 1/3 ---
[*] staged signed bait at C:\Users\aiden\AppData\Local\Temp\zp_lpe\stage.exe
[*] before swap: verified/enqueued=6 rejected403=0 replied=11
[*] swapped validated file -> cmd.exe: True
[*] after swap: verified/enqueued=7 rejected403=9 elapsed=8.36s
[+] elevated shell spawned. proof=C:\Users\aiden\AppData\Local\Temp\zp_lpe\proof2.txt
```

The shell that came out of it:

```text
Mandatory Label\High Mandatory Level                          Label            S-1-16-12288
NT AUTHORITY\Local account and member of Administrators group Well-known group S-1-5-114   Mandatory group, Enabled by default, Enabled group
BUILTIN\Administrators                                        Alias            S-1-5-32-544   Mandatory group, Enabled by default, Enabled group, Group owner
```

Process was `cmd.exe` PID 28592 in session 3 with the title `Administrator:  ZEROPOINT-ELEVATED`, child of stage.exe (PID 26028), and `taskkill /PID 28592` from the medium integrity research shell returned "Access is denied". If you want to verify the signature gate yourself, the bait was a byte-for-byte copy of the shipped helper:

```text
C:\Program Files\Maxon\Services\InstallHelper.exe
  Get-AuthenticodeSignature -> Valid
  Signer SimpleName         -> Maxon Computer GmbH
  sha256 f41f2833feaef623c4088e81f9362c5fa292fa57bd9d803a3a402eb507589f3e
```

And the service log from the same burst, the workers that passed the gate launch the replaced image while everyone else gets rejected:

```text
26-12-12 08:59:24 [INF] InstallHelper: Run installer: C:\Users\aiden\AppData\Local\Temp\zp_lpe\stage.exe
26-12-12 08:59:24 [INF] InstallHelper: Run installer: C:\Users\aiden\AppData\Local\Temp\zp_lpe\stage.exe
26-12-12 08:59:24 [ERR] InstallHelper: The installer signature is invalid.
26-12-12 08:59:24 [ERR] InstallHelper: The installer signature is invalid.
26-12-12 08:59:24 [INF] InstallHelper: Run installer result: 84300 with exit code 1063
26-12-12 08:59:24 [INF] InstallHelper: Run installer result: 84300 with exit code 1
```

Full captures are sitting at the root of this repository if you want the whole thing, `run_output.txt`, `proof_high_il.txt`, `installhelper_log.txt` and `signature_check.txt`. Run the PoC with `python CinemaCoup.py` from an authenticated local session while an administrator is logged in at the console.

The obvious fix is to revalidate the file after opening it and before executing it, pin the signer thumbprint, restrict the pipe ACL, and stop trusting caller supplied arguments the way it does right now. Until then hold tight any machines with Maxon App / Red Giant installed.

If you have a problem with this repository, contact Maxon support.

## Security Research Notice

> [!WARNING]
> **Security Research / Proof of Concept**
>
> CinemaCoup contains proof-of-concept material demonstrating a Windows local privilege escalation vulnerability. The included code is capable of attempting to obtain an elevated administrator process.

This repository is published for security research, vulnerability analysis, and educational purposes.

### Responsible Use

- Only conduct testing in isolated environments or systems you own or have explicit authorization to assess.
- Do not deploy the proof of concept against third-party systems without authorization.
- Do not use this research to facilitate unauthorized access or privilege escalation.
- Review the source code before executing any research material.

### Vulnerability Disclosure

If you identify additional security issues, please follow responsible disclosure practices and notify the affected vendor where appropriate.

For information about reporting security issues involving this repository, see [SECURITY.md](SECURITY.md).

### Legal Disclaimer

All materials are provided **AS IS**, without warranty of any kind.

The author is not responsible for misuse, damage, or unauthorized activity involving this research. Publication does not constitute authorization to test third-party systems.


