// EncryptData.cpp
//
// This file uses the input data and key information to encrypt the input data
//

#include "Main.h"

void encryptData_01(char* data, int datalength)
{

	__asm
	{

		xor eax, eax

		// get the number of rounds and multiply by 4
		mov ecx, dword ptr[gNumRounds]
		shl ecx, 2

		// set the starting index for the number of rounds
		mov ah, byte ptr[gPasswordHash + ecx]
		mov al, byte ptr[gPasswordHash + ecx + 1]

		// get the first values for the key and data
		mov dl, byte ptr [gkey + eax]
		mov esi, dword ptr [data]

		// set loop variable to 0
		xor ecx, ecx 

	START_LOOP :

		// exit loop if loop var is greater than datalength
		cmp ecx, dword ptr[datalength]
		jge DONE
		
		// exclusive-or the current data with current key value and update the data
		mov al, byte ptr [esi + ecx]
		xor al, dl						
		mov byte ptr [esi + ecx], al

		inc ecx	// increment to next 4 bytes

		jmp START_LOOP

DONE:

	}

	return;
} // encryptData_01


void encryptData_02(char* data, int datalength)
{

	__asm
	{
		nop		// REPLACE THIS WITH YOUR ENCRYPT CODE FOR MILESTONE #2
	}

	return;
} // encryptData_02


void encryptData_03(char* data, int datalength)
{

	__asm
	{
		nop		// REPLACE THIS WITH YOUR ENCRYPT CODE FOR MILESTONE #3
	}

	return;
} // encryptData_03


// YOU WILL DELETE ALL THIS CODE BELOW WHEN YOU DO YOUR PROJECT - THIS IS GIVING YOU EXAMPLES OF HOW TO 
// ACCESS gPasswordHash AND gKey

//////////////////////////////////////////////////////////////////////////////////////////////////
// EXAMPLE code to to show how to access global variables
int encryptData(char *data, int dataLength)
{
	int resulti = 0;

	gdebug1 = 0;				// a couple of global variables that could be used for debugging
	gdebug2 = 0;				// also can have a breakpoint in C code

	// You can not declare any local variables in C, but should use resulti to indicate any errors
	// Set up the stack frame and assign variables in assembly if you need to do so
	// access the parameters BEFORE setting up your own stack frame
	// Also, you cannot use a lot of global variables - work with registers

	__asm {
		// you will need to reference some of these global variables
		// (gptrPasswordHash or gPasswordHash), (gptrKey or gkey), gNumRounds

		// simple example that xors 2nd byte of data with 14th byte in the key file
		lea esi,gkey				// put the ADDRESS of gkey into esi
		mov esi,gptrKey;			// put the ADDRESS of gkey into esi (since *gptrKey = gkey)

		lea	esi,gPasswordHash		// put ADDRESS of gPasswordHash into esi
		mov esi,gptrPasswordHash	// put ADDRESS of gPasswordHash into esi (since unsigned char *gptrPasswordHash = gPasswordHash)

		mov al,byte ptr [esi]				// get first byte of password hash
		mov al,byte ptr [esi+4]				// get 5th byte of password hash
		mov ebx,2
		mov al,byte ptr [esi+ebx]			// get 3rd byte of password hash
		mov al,byte ptr [esi+ebx*2]			// get 5th byte of password hash

		mov ax,word ptr [esi+ebx*2]			// gets 5th and 6th bytes of password hash ( gPasswordHash[4] and gPasswordHash[5] ) into ax
		mov eax,dword ptr [esi+ebx*2]		// gets 4 bytes, as in:  unsigned int X = *( (unsigned int*) &gPasswordHash[4] );

		mov al,byte ptr [gkey+ebx]			// get's 3rd byte of gkey[] data

		mov al,byte ptr [gptrKey+ebx]		// THIS IS INCORRECT - will add the address of the gptrKey global variable (NOT the value that gptrKey holds)

		mov al,byte ptr [esi+0xd];			// access 14th byte in gkey[]: 0, 1, 2 ... d is the 14th byte
		mov edi,data				// Put ADDRESS of first data element into edi
		xor byte ptr [edi+1],al		// Exclusive-or the 2nd byte of data with the 14th element of the keyfile
									// NOTE: Keyfile[14] = 0x21, that value changes the case of a letter and flips the LSB
									// Capital "B" = 0x42 becomes lowercase "c" since 0x42 xor 0x21 = 0x63
	}

	return resulti;
} // encryptData

