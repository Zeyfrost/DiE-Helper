/* Virtual machine, sandbox and analysis-tool checks (only scanned, never run; see anti_common.h): the CPUID hypervisor
   bit and vendor string, the VMware backdoor port, SIDT, VirtualBox / VMware registry keys, driver files and processes,
   Sandboxie and Wine, analysis tools by process name and debugger windows by class. */
#include "anti_common.h"

#include <string.h>
#include <tlhelp32.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")

static ANTI_NOINLINE int check_hypervisor_bit(void)
{
    int anRegs[4];
    __cpuid(anRegs, 1);
    return (anRegs[2] >> 31) & 1;
}

static ANTI_NOINLINE int check_hypervisor_vendor(void)
{
    int anRegs[4];
    char szVendor[13];
    __cpuid(anRegs, 0x40000000);
    memcpy(szVendor, &anRegs[1], 4);
    memcpy(szVendor + 4, &anRegs[2], 4);
    memcpy(szVendor + 8, &anRegs[3], 4);
    szVendor[12] = 0;
    return !strcmp(szVendor, "VMwareVMware") || !strcmp(szVendor, "VBoxVBoxVBox") || !strcmp(szVendor, "KVMKVMKVM") || !strcmp(szVendor, "XenVMMXenVMM");
}

static ANTI_NOINLINE int check_descriptor_table(void)
{
    unsigned char abIdt[16] = {0};
#if ANTI_MSVC && !defined(_WIN64)
    __asm sidt abIdt
#elif ANTI_MSVC
    __sidt(abIdt);
#else
    __asm__ volatile("sidt %0" : "=m"(abIdt));
#endif
#ifdef _WIN64
    return abIdt[9] == 0xFF;  // an old "red pill": the IDT sits high only in some virtual machines
#else
    return abIdt[5] == 0xFF;
#endif
}

#if !(ANTI_MSVC && defined(_WIN64))
static ANTI_NOINLINE int check_vmware_port(void)
{
    unsigned int nMagic = 0;
#if ANTI_MSVC
    __asm {
        mov eax, 0x564D5868
        mov ebx, 0
        mov ecx, 0x0A
        mov edx, 0x5658
        in eax, dx
        mov nMagic, ebx
    }
#else
    __asm__ volatile("inl %%dx, %%eax" : "=b"(nMagic) : "a"(0x564D5868), "b"(0), "c"(0x0A), "d"(0x5658));
#endif
    return nMagic == 0x564D5868;
}
#endif

static ANTI_NOINLINE int check_vm_artefacts(void)
{
    HKEY hKey = NULL;

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Oracle\\VirtualBox Guest Additions", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return 1;
    }

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\VMware, Inc.\\VMware Tools", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return 1;
    }

    if (GetFileAttributesA("C:\\Windows\\System32\\drivers\\VBoxMouse.sys") != INVALID_FILE_ATTRIBUTES) {
        return 1;
    }

    if (GetFileAttributesA("C:\\Windows\\System32\\drivers\\vmhgfs.sys") != INVALID_FILE_ATTRIBUTES) {
        return 1;
    }

    return (GetModuleHandleA("SbieDll.dll") != NULL) || (GetProcAddress(GetModuleHandleA("kernel32.dll"), "wine_get_unix_file_name") != NULL);
}

static ANTI_NOINLINE int check_processes(void)
{
    static const wchar_t *apszNames[] = {L"vboxservice.exe", L"vmtoolsd.exe",   L"x64dbg.exe",   L"x32dbg.exe",  L"ollydbg.exe",
                                         L"ida64.exe",       L"windbg.exe",     L"procmon.exe",  L"wireshark.exe", L"ProcessHacker.exe"};
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W entry = {sizeof(entry)};
    int bFound = 0;

    for (BOOL bMore = Process32FirstW(hSnapshot, &entry); bMore && !bFound; bMore = Process32NextW(hSnapshot, &entry)) {
        for (int i = 0; i < (int)(sizeof(apszNames) / sizeof(apszNames[0])); i++) {
            bFound = bFound || (_wcsicmp(entry.szExeFile, apszNames[i]) == 0);
        }
    }

    CloseHandle(hSnapshot);
    return bFound;
}

static ANTI_NOINLINE int check_windows(void)
{
    return (FindWindowA("OLLYDBG", NULL) != NULL) || (FindWindowW(L"WinDbgFrameClass", NULL) != NULL) || (FindWindowA("ObsidianGUI", NULL) != NULL);
}

int main(void)
{
    ANTI_REACT("hypervisor bit", check_hypervisor_bit());
    ANTI_REACT("hypervisor vendor", check_hypervisor_vendor());
    ANTI_REACT("descriptor table", check_descriptor_table());
    ANTI_REACT("VM artefacts", check_vm_artefacts());
    ANTI_REACT("analysis tools", check_processes());
    ANTI_REACT("debugger windows", check_windows());
#if !(ANTI_MSVC && defined(_WIN64))
    ANTI_REACT("VMware port", check_vmware_port());  // a profiler asks too (Visual Studio's): the reaction decides
#endif
    return 0;
}
