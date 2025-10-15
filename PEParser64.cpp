
#include <string>
#include "PEParser64.h"
#include <Windows.h>
#include <fstream>
#include <iostream>
#include <vector>



template<typename T>
T RemoteParse(HANDLE prochandle, LPVOID baseaddress) {
	T a{ 0 };

	SIZE_T bytesread;
	ReadProcessMemory(prochandle, baseaddress, &a, sizeof(a), &bytesread);

	return a;
}


int PEParser64::parse_from_file(const char* filepath) {
	

	this->isparsedfromfile = true;
	
	std::ifstream inputfile(filepath, std::ios::binary );

	if (!inputfile.is_open()) {
		std::cout << "unable to open the file " << std::endl;
		return 0;
	}

	inputfile.seekg(0, std::ios::end);
	long long fileSize = inputfile.tellg();
	inputfile.seekg(0, std::ios::beg);

	this->buffer.resize( fileSize);
	inputfile.read( (char *) & buffer[0], fileSize);
	

	return 1;
}


int PEParser64::parse_from_memory(HANDLE prochandle, void* baseaddress) {

	this->isparsedfromfile = false;

	byte buffer[2];
	int res = ReadProcessMemory(prochandle, baseaddress, &buffer, 2, NULL);
	if (res == 0) {
		std::cout << "ReadProcessMemory failed: " << GetLastError() << std::endl;
		return 0;
	}


	if (buffer[0] != 0x4d || buffer[1] != 0x5a) {
		std::cout << "It's not PE file" << std::endl;
		return 0;
	}


	IMAGE_DOS_HEADER dosheader =  RemoteParse<IMAGE_DOS_HEADER>(prochandle, baseaddress);

	IMAGE_NT_HEADERS64 ntheader = RemoteParse<IMAGE_NT_HEADERS64>(prochandle, (LPVOID)((long long)baseaddress  + dosheader.e_lfanew));

	if (ntheader.FileHeader.Machine != 0x8664 || ntheader.OptionalHeader.Magic != 0x20B) {
		std::cout << "It's not 64 bit" << std::endl;
		return 0;
	}

	// if its 64 bit then we copy contents
	this->buffer.resize(ntheader.OptionalHeader.SizeOfImage);

	res = ReadProcessMemory(prochandle, baseaddress, &this->buffer[0], ntheader.OptionalHeader.SizeOfImage,
		NULL);

	if (res == 0) {
		std::cout << "ReadProcessMemory failed: " << GetLastError() << std::endl;
		return 0;
	}


	// 1 for success
	return 1;

}


IMAGE_DOS_HEADER PEParser64::get_dos_header() {

	IMAGE_DOS_HEADER* header =  (IMAGE_DOS_HEADER*) & (this->buffer[0]);
	return *header;

}


IMAGE_NT_HEADERS64 PEParser64::get_nt_header() {

	IMAGE_DOS_HEADER dosheader = this->get_dos_header();

	IMAGE_NT_HEADERS64* ntheader = (IMAGE_NT_HEADERS64*) & (this->buffer[dosheader.e_lfanew]);

	return *ntheader;

}


std::vector<IMAGE_SECTION_HEADER> PEParser64::get_sections() {

	auto dosheader = this->get_dos_header();
	auto ntheader = this->get_nt_header();


	std::vector<IMAGE_SECTION_HEADER> sections(ntheader.FileHeader.NumberOfSections);

	for (int i = 0;i < ntheader.FileHeader.NumberOfSections;i++) {

		IMAGE_SECTION_HEADER* section =  (IMAGE_SECTION_HEADER*)&(this->buffer
			[dosheader.e_lfanew + sizeof(ntheader) +
			(i * sizeof(IMAGE_SECTION_HEADER))]);

		sections[i] = *section;

	}

	return sections;

}




unsigned int PEParser64::rva2offset(unsigned int rva) {
	auto sections = this->get_sections();

	for (auto section : sections) {
		if (section.VirtualAddress <= rva && rva <= (
			section.VirtualAddress + section.Misc.VirtualSize)) {

			// we found rva in this section
			int diff = rva - section.VirtualAddress;

			return diff + section.PointerToRawData;

		}
	}

	return 0;
}



std::vector<MY_IMPORTS> PEParser64::get_imports() {
	

	std::vector<MY_IMPORTS> imports;

	auto dosheader = this->get_dos_header();
	auto ntheader = this->get_nt_header();


	if (ntheader.OptionalHeader.DataDirectory[1].Size == 0) {
		// no imports are present
		return imports;
	}

	if (this->isparsedfromfile) {
		// we need to convert all relative virtual addresses RVAs to their
		// corresponding raw offsets in file contents

		

		long importoffset =  this->rva2offset(ntheader.OptionalHeader.DataDirectory[1].VirtualAddress);

		IMAGE_IMPORT_DESCRIPTOR* import = (IMAGE_IMPORT_DESCRIPTOR*)( & (this->buffer[importoffset]));

		int i = 0;
		while (import->Name!=0) {

			std::map<std::string, unsigned int> func;

			auto nameoffset = this->rva2offset(import->Name);
			std::string dllname = (const char *) & this->buffer[nameoffset];

			//std::cout << "DLL name: " << dllname << std::endl;
			
			auto ogfirstthunkptr = this->rva2offset(import->OriginalFirstThunk);
			auto firstthunkptr = this->rva2offset(import->FirstThunk);

			for (int i = 0;;i++) {
				long long ogfirstthunk = *(long long*)&this->buffer[ogfirstthunkptr+i*8];

				if (ogfirstthunk == 0) break;

				auto funcnamerva = this->rva2offset(ogfirstthunk);
				try {

					std::string functionname = (const char*)&(this->buffer.at(funcnamerva + 2));
					//std::cout << "Function name: " << functionname << std::endl;
					if (functionname == "") {
						continue;
					}

					long long firstthunk = *(long long*)&this->buffer[firstthunkptr + i * 8];
					//std::cout << "First thunk: " << std::hex << firstthunk << std::endl;

					func.insert({ functionname,firstthunk });

				}
				catch (...) {

				}

			}
			
			imports.push_back({ dllname,func });




			import = (IMAGE_IMPORT_DESCRIPTOR*)( & (this->buffer[importoffset
			+(i*sizeof(IMAGE_IMPORT_DESCRIPTOR))]));
			
			i++;



		}

		



	}
	
	
	else {

		long importoffset = ntheader.OptionalHeader.DataDirectory[1].VirtualAddress;

		IMAGE_IMPORT_DESCRIPTOR* import = (IMAGE_IMPORT_DESCRIPTOR*)(&(this->buffer[importoffset]));

		int i = 0;
		while (import->Name != 0) {

			std::map<std::string, unsigned int> func;

			auto nameoffset = import->Name;
			std::string dllname = (const char*)&this->buffer[nameoffset];

			std::cout << "Size of our buffer: " << this->buffer.size() << std::endl;
			std::cout << "DLL name: " << dllname << std::endl;

			auto ogfirstthunkptr = import->OriginalFirstThunk;
			auto firstthunkptr = import->FirstThunk;

			for (int i = 0;;i++) {
				long long ogfirstthunk = *(long long*)&this->buffer[ogfirstthunkptr + i * 8];

				if (ogfirstthunk == 0) break;

				auto funcnamerva = ogfirstthunk;

				try {

					std::string functionname = (const char*)&(this->buffer.at(funcnamerva + 2));
					//std::cout << "Function name: " << functionname << std::endl;
					

					long long firstthunk = *(long long*)&this->buffer[firstthunkptr + i * 8];
					//std::cout << "First thunk: " << std::hex << firstthunk << std::endl;

					func.insert({ functionname,firstthunk });

				}
				catch (...) {

				}

				// we need to return 
				// dllname, functionname and  firstthunk

			}

			imports.push_back({ dllname,func });




			import = (IMAGE_IMPORT_DESCRIPTOR*)( & (this->buffer[importoffset
						+ (i * sizeof(IMAGE_IMPORT_DESCRIPTOR))]));

			i++;



		}


	}
	

	return imports;
}



std::vector<int> PEParser64::get_base_relocations() {

	std::vector<int> relocations;

	auto dosheader = this->get_dos_header();
	auto ntheader = this->get_nt_header();

	if (ntheader.OptionalHeader.DataDirectory[5].Size == 0) {

		// no base relocations needed, just return
		return relocations;
	}



	if (this->isparsedfromfile) {

	


		auto baserelocoffset = this->rva2offset(ntheader.OptionalHeader.DataDirectory[5].VirtualAddress);



		IMAGE_BASE_RELOCATION* basereloc = (IMAGE_BASE_RELOCATION*)&(this->buffer[baserelocoffset]);

		int initialsize = 0;
		
		while (initialsize<ntheader.OptionalHeader.DataDirectory[5].Size) {

			std::cout << "Virtual address rva: " << std::hex << basereloc->VirtualAddress << std::endl;
			std::cout << "Page size: " << std::hex << basereloc->SizeOfBlock << std::endl;


			int entriescount = (basereloc->SizeOfBlock - 8) / 2;
			for (int i = 0;i < entriescount;i++) {
				short relocrva = *(short*)(&this->buffer[baserelocoffset + 8 + i * 2]);
			
				// checking if the first byte is A for 64bit
				if ((relocrva & 0xF000) == 0xA000) {
					//std::cout << "reloc rva: " << std::hex << relocrva << std::endl;
					int finalrelocrva = (relocrva & 0x0FFF) + basereloc->VirtualAddress;
					std::cout << "final reloc rva: " << std::hex << finalrelocrva << std::endl;
				
					relocations.push_back(finalrelocrva);
				}

				
			}


			baserelocoffset +=  basereloc->SizeOfBlock;
			initialsize += basereloc->SizeOfBlock;
			basereloc = (IMAGE_BASE_RELOCATION*)&(this->buffer[baserelocoffset]);

		}




	}

	else {

		

		int baserelocoffset = ntheader.OptionalHeader.DataDirectory[5].VirtualAddress;



		IMAGE_BASE_RELOCATION* basereloc = (IMAGE_BASE_RELOCATION*)&(this->buffer[baserelocoffset]);

		int initialsize = 0;

		while (initialsize < ntheader.OptionalHeader.DataDirectory[5].Size) {

			std::cout << "Virtual address rva: " << std::hex << basereloc->VirtualAddress << std::endl;
			std::cout << "Page size: " << std::hex << basereloc->SizeOfBlock << std::endl;


			int entriescount = (basereloc->SizeOfBlock - 8) / 2;
			for (int i = 0;i < entriescount;i++) {
				short relocrva = *(short*)(&this->buffer[baserelocoffset + 8 + i * 2]);

				// checking if the first byte is A for 64bit
				if ((relocrva & 0xF000) == 0xA000) {
					//std::cout << "reloc rva: " << std::hex << relocrva << std::endl;
					int finalrelocrva = (relocrva & 0x0FFF) + basereloc->VirtualAddress;
					//std::cout << "final reloc rva: " << std::hex << finalrelocrva << std::endl;

					relocations.push_back(finalrelocrva);
				}


			}


			baserelocoffset += basereloc->SizeOfBlock;
			initialsize += basereloc->SizeOfBlock;
			basereloc = (IMAGE_BASE_RELOCATION*)&(this->buffer[baserelocoffset]);

		}


	}



	return relocations;
}



