#!/usr/bin/env python3

import os
import sys
import psutil
import win32api
import win32con
import win32process
import argparse
from pathlib import Path
from colorama import init, Fore, Style
from tabulate import tabulate
import json
from datetime import datetime

init(autoreset=True)

class DLLHijackScanner:
    def __init__(self):
        self.vulnerable_processes = []
        self.hijack_opportunities = []
        self.dll_search_order = [
            "Application Directory",
            "System32 Directory", 
            "System Directory",
            "Windows Directory",
            "Current Directory",
            "PATH Environment Variable"
        ]
    
    def print_banner(self):
        banner = f"""
{Fore.CYAN}╔══════════════════════════════════════════════════════════════╗
║                 DLL Hijacking Educational Scanner            ║
║                    For Cybersecurity Training                ║
╚══════════════════════════════════════════════════════════════╝{Style.RESET_ALL}

{Fore.YELLOW}⚠️  EDUCATIONAL PURPOSES ONLY ⚠️{Style.RESET_ALL}
This tool is designed for cybersecurity education and authorized testing only.

"""
        print(banner)
    
    def get_process_modules(self, pid):
        try:
            handle = win32api.OpenProcess(
                win32con.PROCESS_QUERY_INFORMATION | win32con.PROCESS_VM_READ, 
                False, 
                pid
            )
            modules = win32process.EnumProcessModules(handle)
            module_info = []
            
            for module in modules:
                try:
                    module_name = win32process.GetModuleFileNameEx(handle, module)
                    module_info.append({
                        'name': os.path.basename(module_name),
                        'path': module_name,
                        'base_address': hex(module)
                    })
                except:
                    continue
                    
            win32api.CloseHandle(handle)
            return module_info
        except Exception as e:
            return []
    
    def analyze_dll_search_paths(self, process_path):
        vulnerabilities = []
        process_dir = os.path.dirname(process_path)
        
        if os.access(process_dir, os.W_OK):
            vulnerabilities.append({
                'type': 'Writable Application Directory',
                'path': process_dir,
                'risk': 'HIGH',
                'description': 'Application directory is writable, allowing DLL placement'
            })
        
        current_dir = os.getcwd()
        if os.access(current_dir, os.W_OK):
            vulnerabilities.append({
                'type': 'Current Directory Hijacking',
                'path': current_dir,
                'risk': 'MEDIUM',
                'description': 'Current directory may be used for DLL loading'
            })
        
        path_dirs = os.environ.get('PATH', '').split(os.pathsep)
        for path_dir in path_dirs:
            if path_dir and os.path.exists(path_dir) and os.access(path_dir, os.W_OK):
                vulnerabilities.append({
                    'type': 'Writable PATH Directory',
                    'path': path_dir,
                    'risk': 'MEDIUM',
                    'description': 'PATH directory is writable'
                })
        
        return vulnerabilities
    
    def check_missing_dlls(self, process_path):
        missing_dlls = []
        common_hijack_targets = [
            'version.dll',
            'dwmapi.dll',
            'cryptsp.dll',
            'wlanapi.dll',
            'winnsi.dll',
            'msimg32.dll'
        ]
        
        process_dir = os.path.dirname(process_path)
        
        for dll in common_hijack_targets:
            dll_path = os.path.join(process_dir, dll)
            if not os.path.exists(dll_path):
                system_paths = [
                    os.path.join(os.environ.get('WINDIR', ''), 'System32'),
                    os.path.join(os.environ.get('WINDIR', ''), 'SysWOW64')
                ]
                
                found_in_system = False
                for sys_path in system_paths:
                    if os.path.exists(os.path.join(sys_path, dll)):
                        found_in_system = True
                        break
                
                if found_in_system:
                    missing_dlls.append({
                        'dll_name': dll,
                        'target_path': dll_path,
                        'risk': 'HIGH' if dll in ['version.dll', 'dwmapi.dll'] else 'MEDIUM',
                        'description': f'Missing {dll} in application directory'
                    })
        
        return missing_dlls
    
    def scan_process(self, process_name=None, pid=None):
        if pid:
            try:
                process = psutil.Process(pid)
                processes = [process]
            except psutil.NoSuchProcess:
                print(f"{Fore.RED}Process with PID {pid} not found{Style.RESET_ALL}")
                return
        elif process_name:
            processes = [p for p in psutil.process_iter(['pid', 'name', 'exe']) 
                        if p.info['name'] and process_name.lower() in p.info['name'].lower()]
        else:
            processes = list(psutil.process_iter(['pid', 'name', 'exe']))
        
        print(f"{Fore.GREEN}Scanning {len(processes)} process(es) for DLL hijacking opportunities...{Style.RESET_ALL}\\n")
        
        results = []
        
        for process in processes:
            try:
                process_info = process.as_dict(['pid', 'name', 'exe'])
                if not process_info['exe']:
                    continue
                
                print(f"Analyzing: {process_info['name']} (PID: {process_info['pid']})")
                
                path_vulns = self.analyze_dll_search_paths(process_info['exe'])
                
                missing_dlls = self.check_missing_dlls(process_info['exe'])
                
                modules = self.get_process_modules(process_info['pid'])
                
                if path_vulns or missing_dlls:
                    results.append({
                        'process': process_info,
                        'path_vulnerabilities': path_vulns,
                        'missing_dlls': missing_dlls,
                        'loaded_modules': len(modules)
                    })
                
            except (psutil.NoSuchProcess, psutil.AccessDenied, PermissionError):
                continue
        
        return results
    
    def generate_report(self, results, output_file=None):
        if not results:
            print(f"{Fore.YELLOW}No DLL hijacking opportunities found.{Style.RESET_ALL}")
            return
        
        print(f"\\n{Fore.CYAN}=== DLL HIJACKING VULNERABILITY REPORT ==={Style.RESET_ALL}\\n")
        
        summary_data = []
        total_high_risk = 0
        total_medium_risk = 0
        
        for result in results:
            high_risk = sum(1 for v in result['path_vulnerabilities'] + result['missing_dlls'] 
                          if v['risk'] == 'HIGH')
            medium_risk = sum(1 for v in result['path_vulnerabilities'] + result['missing_dlls'] 
                            if v['risk'] == 'MEDIUM')
            
            total_high_risk += high_risk
            total_medium_risk += medium_risk
            
            summary_data.append([
                result['process']['name'],
                result['process']['pid'],
                high_risk,
                medium_risk,
                result['loaded_modules']
            ])
        
        print(tabulate(
            summary_data,
            headers=['Process', 'PID', 'High Risk', 'Medium Risk', 'Loaded DLLs'],
            tablefmt='grid'
        ))
        
        print(f"\\n{Fore.RED}Total High Risk Vulnerabilities: {total_high_risk}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Total Medium Risk Vulnerabilities: {total_medium_risk}{Style.RESET_ALL}")
        
        print(f"\\n{Fore.CYAN}=== DETAILED FINDINGS ==={Style.RESET_ALL}\\n")
        
        for result in results:
            print(f"{Fore.WHITE}Process: {result['process']['name']} (PID: {result['process']['pid']}){Style.RESET_ALL}")
            print(f"Executable: {result['process']['exe']}\\n")
            
            if result['path_vulnerabilities']:
                print(f"{Fore.YELLOW}Path Vulnerabilities:{Style.RESET_ALL}")
                for vuln in result['path_vulnerabilities']:
                    risk_color = Fore.RED if vuln['risk'] == 'HIGH' else Fore.YELLOW
                    print(f"  {risk_color}• {vuln['type']} ({vuln['risk']}){Style.RESET_ALL}")
                    print(f"    Path: {vuln['path']}")
                    print(f"    Description: {vuln['description']}\\n")
            
            if result['missing_dlls']:
                print(f"{Fore.YELLOW}Missing DLL Opportunities:{Style.RESET_ALL}")
                for dll in result['missing_dlls']:
                    risk_color = Fore.RED if dll['risk'] == 'HIGH' else Fore.YELLOW
                    print(f"  {risk_color}• {dll['dll_name']} ({dll['risk']}){Style.RESET_ALL}")
                    print(f"    Target Path: {dll['target_path']}")
                    print(f"    Description: {dll['description']}\\n")
            
            print("-" * 80 + "\\n")
        
        if output_file:
            report_data = {
                'scan_date': datetime.now().isoformat(),
                'summary': {
                    'total_processes_scanned': len(results),
                    'total_high_risk': total_high_risk,
                    'total_medium_risk': total_medium_risk
                },
                'detailed_results': results
            }
            
            with open(output_file, 'w') as f:
                json.dump(report_data, f, indent=2, default=str)
            
            print(f"{Fore.GREEN}Report saved to: {output_file}{Style.RESET_ALL}")
    
    def show_defensive_measures(self):
        print(f"\\n{Fore.CYAN}=== DEFENSIVE MEASURES ==={Style.RESET_ALL}\\n")
        
        measures = [
            "1. Use DLL signing and verify signatures before loading",
            "2. Implement proper DLL search path hardening",
            "3. Use SetDllDirectory() to specify safe DLL locations",
            "4. Enable Windows Defender Application Control (WDAC)",
            "5. Use Process Monitor to audit DLL loading behavior",
            "6. Implement least-privilege principles",
            "7. Regular security assessments and penetration testing",
            "8. Use ASLR and DEP protections",
            "9. Monitor for suspicious DLL modifications",
            "10. Educate developers on secure coding practices"
        ]
        
        for measure in measures:
            print(f"{Fore.GREEN}{measure}{Style.RESET_ALL}")
        
        print(f"\\n{Fore.YELLOW}For more information, refer to:{Style.RESET_ALL}")
        print("• Microsoft Security Advisory on DLL Hijacking")
        print("• MITRE ATT&CK Framework - T1574.001")
        print("• OWASP Secure Coding Practices")

def main():
    parser = argparse.ArgumentParser(
        description="Educational DLL Hijacking Scanner for Cybersecurity Training",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python dll_hijack_scanner.py --process notepad.exe
  python dll_hijack_scanner.py --pid 1234
  python dll_hijack_scanner.py --all --output report.json
  python dll_hijack_scanner.py --defensive-measures
        """
    )
    
    parser.add_argument('--process', '-p', help='Target process name to scan')
    parser.add_argument('--pid', type=int, help='Target process PID to scan')
    parser.add_argument('--all', action='store_true', help='Scan all running processes')
    parser.add_argument('--output', '-o', help='Output report to JSON file')
    parser.add_argument('--defensive-measures', action='store_true', help='Show defensive recommendations')
    
    args = parser.parse_args()
    
    scanner = DLLHijackScanner()
    scanner.print_banner()
    
    if args.defensive_measures:
        scanner.show_defensive_measures()
        return
    
    if not any([args.process, args.pid, args.all]):
        print(f"{Fore.YELLOW}Please specify a target: --process, --pid, or --all{Style.RESET_ALL}")
        parser.print_help()
        return
    
    if args.all:
        results = scanner.scan_process()
    elif args.process:
        results = scanner.scan_process(process_name=args.process)
    elif args.pid:
        results = scanner.scan_process(pid=args.pid)
    
    scanner.generate_report(results, args.output)
    
    print(f"\\n{Fore.CYAN}Educational Note:{Style.RESET_ALL}")
    print("This scan helps identify potential attack vectors for educational purposes.")
    print("Use this knowledge to improve security defenses and awareness.")

if __name__ == "__main__":
    main()
