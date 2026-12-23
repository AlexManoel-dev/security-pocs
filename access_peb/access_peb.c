#include <stdio.h>
#include <stdlib.h>
#include <windows.h>
#include <winnt.h>
#include <winternl.h>

typedef BOOL (WINAPI *CreateProcessA_t)(
  LPCSTR                lpApplicationName,
  LPSTR                 lpCommandLine,
  LPSECURITY_ATTRIBUTES lpProcessAttributes,
  LPSECURITY_ATTRIBUTES lpThreadAttributes,
  BOOL                  bInheritHandles,
  DWORD                 dwCreationFlags,
  LPVOID                lpEnvironment,
  LPCSTR                lpCurrentDirectory,
  LPSTARTUPINFOA        lpStartupInfo,
  LPPROCESS_INFORMATION lpProcessInformation
);

unsigned long long fnv1a_64(const char *str) {
    unsigned long long hash = 14695981039346656037ULL;
    unsigned long long fnv_prime = 1099511628211ULL;

    while (*str) {
        hash ^= (unsigned char)*str;
        hash *= fnv_prime;
        str++;
    }

    return hash;
}

PVOID resolve_dll(LIST_ENTRY *module_list, PWSTR dllPathName) {
    // Primeiro LIST_ENTRY da lista encadeada
    LIST_ENTRY *current_module = module_list->Flink;

    while(current_module != module_list) {
        // Representa cada módulo que tem as informações de cada dll, usando o CONTAINING_RECORD pra conseguir o endereço base do LDR_DATA_TABLE_ENTRY baseado no campo InMemoryOrderLinks
        LDR_DATA_TABLE_ENTRY *module = CONTAINING_RECORD(current_module, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);

        if(wcscmp(module->FullDllName.Buffer, dllPathName) == 0) {
            return module->DllBase;
        }
        
        current_module = current_module->Flink;
    }

    return NULL;
}

// Falta entrar na DLL e navegar pela export table pra pegar o nome da função, bater com o ordinal e retornar o endereço pro ponteiro, e ainda fazer o ponteiro pra função CreateProcessA
// Usar a função de hash em cada nome do loop pra bater igual com o que tá vindo do resolve_function sendo chamado na main
PVOID resolve_function(PVOID dllAddressBase, unsigned long long hash) {
    IMAGE_DOS_HEADER *dos_header = (IMAGE_DOS_HEADER *)dllAddressBase;
    IMAGE_NT_HEADERS64 *nt_header = (IMAGE_NT_HEADERS64 *)((BYTE *)dllAddressBase + dos_header->e_lfanew);
    IMAGE_OPTIONAL_HEADER64 *optional_header = &nt_header->OptionalHeader;
    IMAGE_DATA_DIRECTORY *image_export_directory = &optional_header->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_EXPORT_DIRECTORY *export_directory = (IMAGE_EXPORT_DIRECTORY *)((BYTE *)dllAddressBase + image_export_directory->VirtualAddress);
    DWORD *address_of_names = (DWORD *)((BYTE *)dllAddressBase + export_directory->AddressOfNames);
    DWORD *address_of_functions = (DWORD *)((BYTE *)dllAddressBase + export_directory->AddressOfFunctions);
    WORD *address_of_ordinals = (WORD *)((BYTE *)dllAddressBase + export_directory->AddressOfNameOrdinals);
    for (size_t i = 0; i < export_directory->NumberOfNames; i++)
    {
        WORD function_ordinal = address_of_ordinals[i];
        DWORD function_rva = address_of_functions[function_ordinal];
        char *function_name = (char *)((BYTE *)dllAddressBase + address_of_names[i]);
        void *function_address = (void *)((BYTE *)dllAddressBase + function_rva);
        if(fnv1a_64(function_name) == hash) {
            printf("Index: %zu\n", i);
            printf("Name: %s\n", function_name);
            printf("Address: %p\n", function_address);
            printf("Ordinal: %d\n", function_ordinal);

            return function_address;
        }
    }
    
    return NULL;
    // IMAGE_OPTIONAL_HEADER *optional_header = CONTAINING_RECORD(dllAddressBase, IMAGE_OPTIONAL_HEADER, ImageBase);
    // printf("dllAddressBase: %p\n", dllAddressBase);
    // printf("Hash: 0x%I64x\n", hash);
}

int main(){
    // Sempre usar ponteiros ao invés de copiar as structs
    PEB *peb = (PEB*)(__readgsqword(0x60));

    // Lista de módulos baseado no endereço da peb, onde fica as listas, carregadas por ordem de carregamento, por ordem de localização na memória e ordem de inicialização
    PEB_LDR_DATA *ldr = peb->Ldr;
    
    // Lista encadeada dos módulos
    LIST_ENTRY *module_list = &ldr->InMemoryOrderModuleList;

    PVOID pKernel32DllBase = resolve_dll(module_list, L"C:\\WINDOWS\\System32\\KERNEL32.DLL");
    CreateProcessA_t pCreateProcess = NULL;
    if(pKernel32DllBase != NULL) {
        pCreateProcess = (CreateProcessA_t)resolve_function(pKernel32DllBase, 0x9c757b1c853aef89);
    }
    
    STARTUPINFOA si = {0};
    PROCESS_INFORMATION pi = {0};

    si.cb = sizeof(si);
    BOOL result = pCreateProcess(
        "C:\\Windows\\System32\\notepad.exe",
        NULL,
        NULL,
        NULL,
        FALSE,
        0,
        NULL,
        NULL,
        &si,
        &pi
    );

    return 0;
}