#include "PEParser64.h"
#include <iostream>

int main() {

	PEParser64 pe;
	
	//pe.parse_from_file("C:\\Windows\\System32\\notepad.exe\0");
	
	HANDLE prochandle = OpenProcess(PROCESS_ALL_ACCESS, 0, 22080);
	if (prochandle != NULL) {

		int res = pe.parse_from_memory(prochandle,(void *)0x7ff6ac980000);
		if (res == 0) {
			return 1;
		}

		IMAGE_DOS_HEADER dosheader = pe.get_dos_header();
		std::cout << std::hex << dosheader.e_magic << std::endl;
		std::cout << std::hex << dosheader.e_lfanew << std::endl;

		auto ntheader = pe.get_nt_header();
		std::cout << std::hex << ntheader.OptionalHeader.AddressOfEntryPoint << std::endl;
		std::cout << std::hex << ntheader.FileHeader.Machine << std::endl;


		std::vector<IMAGE_SECTION_HEADER> sections = pe.get_sections();

		for (auto section : sections) {
			std::cout << "Section raw address: " << std::hex << section.PointerToRawData << std::endl;
			std::cout << "Virtual Address: " << std::hex << section.VirtualAddress << std::endl;
		}


		 auto imports = pe.get_imports();

		for (auto import : imports) {
			std::cout << "DLL Name: " <<  import.dllname << std::endl;

			for (auto &func : import.functioninfo) {
				std::cout << "Function name: " << func.first << std::endl;
				std::cout << "Firstthunk: " <<  std::hex<<func.second << std::endl;
				std::cout << "\n";
			}

		}


		std::vector<int> relocations = pe.get_base_relocations();
		for (int reloc : relocations) {
			std::cout << "Reloc RVA: " << std::hex << reloc << std::endl;
		}

		CloseHandle(prochandle);
	}


	/*IMAGE_DOS_HEADER dosheader = pe.get_dos_header();
	std::cout << std::hex << dosheader.e_lfanew << std::endl;

	auto ntheader =  pe.get_nt_header();
	std::cout << std::hex << ntheader.OptionalHeader.AddressOfEntryPoint << std::endl;

	std::vector<IMAGE_SECTION_HEADER> sections = pe.get_sections();

	for (auto section : sections) {
		std::cout << "Section raw address: " << std::hex << section.PointerToRawData << std::endl;
		std::cout << "Virtual Address: " << std::hex << section.VirtualAddress << std::endl;
	}


	std::vector<MY_IMPORTS> imports = pe.get_imports();

	for (auto import : imports) {
		std::cout << "DLL Name: " <<  import.dllname << std::endl;

		for (auto &func : import.functioninfo) {
			std::cout << "Function name: " << func.first << std::endl;
			std::cout << "Firstthunk: " <<  std::hex<<func.second << std::endl;
			std::cout << "\n";
		}

	}

	std::vector<int> relocations =  pe.get_base_relocations();
	for (int reloc : relocations) {
		std::cout << "Reloc RVA: " << std::hex << reloc << std::endl;
	}*/

	return 0;

}
