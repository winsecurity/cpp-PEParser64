#pragma once


#include <string>
#include <Windows.h>
#include <vector>
#include <map>



struct MY_IMPORTS {
	std::string dllname;
	std::map<std::string, unsigned int> functioninfo;
};


class PEParser64 {


	
public:
	bool isparsedfromfile;
	std::vector<byte> buffer;
	
public:
	int parse_from_file(const char* filepath);

	int parse_from_memory(HANDLE prochandle, void* baseaddress);
	unsigned int rva2offset(unsigned int);

	IMAGE_DOS_HEADER get_dos_header();

	IMAGE_NT_HEADERS64 get_nt_header();

	std::vector<IMAGE_SECTION_HEADER> get_sections();


	std::vector<MY_IMPORTS> get_imports();

	

	std::vector<int> get_base_relocations();
	

};
