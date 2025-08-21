## ⚠️ EDUCATIONAL PURPOSES ONLY ⚠️

This project is designed to scan after vulnerable processes that you can peform DLL Hijacking on (IT DOSENT HIJACK FOR YOU ONLY SHOWS VULNERABLE PROCESSES).

## Overview!
DLL Hijacking is a technqiue where malicious DLLs are placed in locations where legitimate applications will load them instead of the intended DLLs.
This can lead to various things such as Remote code execution, UAC Bypassing, Privelege escalation and so on.

## Installation!
```bash
pip install -r requirements.txt
```

## Usage!
```bash
python dll_hijack_scanner.py --process <application.exe>
```

## Example Usage!
Scan specific processes
```bash
python dll_hijack_scanner.py --process
```
Scan all processes
```bash
python dll_hijack_scanner.py --all
```
Scan a speicifc PID
```bash
python dll_hijack_scanner.py --pid 1234
```



