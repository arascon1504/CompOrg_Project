// DecryptData.cpp
//
// THis file uses the input data and key information to decrypt the input data
//

#include "Main.h"

void decryptData_01(char* data, int sized)
{
	__asm
	{

		push esi
		push edi
		xor eax, eax

		// get the number of rounds and multiply by 4
		mov ecx, dword ptr[gNumRounds]
		shl ecx, 2

		// set the index based on the number of rounds (0 for M1, M2)
		mov esi, dword ptr[gptrPasswordHash]
		mov ah, byte ptr[esi]
		mov al, byte ptr[esi + 1]

		// get the first values for the key and data
		mov edi, dword ptr[gptrKey]
		mov dl, byte ptr[edi + eax]
		mov esi, dword ptr[data]

		// set loop variable to 0
		xor ecx, ecx

START_LOOP :

		// exit loop if loop var is greater than sized
		cmp ecx, dword ptr[sized]
		jge DONE

		// exclusive-or the current data with current key value and update the data
		mov al, byte ptr[esi + ecx]
		xor al, dl
		mov byte ptr[esi + ecx], al

		inc ecx	// increment the loop variable

		jmp START_LOOP

DONE :
		pop edi
		pop esi

	}

	return;
} // decryptData_01


void decryptData_02(char* data, int sized)
{
	__asm
	{
		
		push esi
		push edi
		push ebx
		xor eax, eax

		// get the number of rounds and multiply by 4
		mov ecx, dword ptr[gNumRounds]
		shl ecx, 2

		// set the index based on the number of rounds (0 for M1, M2)
		mov esi, dword ptr[gptrPasswordHash]
		mov ah, byte ptr[esi]
		mov al, byte ptr[esi + 1]

		// get the first values for the key and data
		mov edi, dword ptr[gptrKey]
		mov dl, byte ptr[edi + eax]
		mov esi, dword ptr[data]

		// set loop variable and temporary byte storage to 0
		xor ecx, ecx
		xor ebx, ebx

START_LOOP :	// reverse the order and direction of encryption steps

		// exit loop if loop var is greater than sized
		cmp ecx, dword ptr[sized]
		jge DONE

		// load the current byte of data and save it in a temporary storage variable
		mov al, byte ptr[esi + ecx]
		mov bh, al


		// (#A) rotate nibbles right
		push ecx

		mov cl, al
		and cl, 0xEE	// isolate the top 3 bits of each nibble and rotate right
		ror cl, 1

		mov ch, al
		and ch, 0x11	// isolate the bottom bit of each nibble and shift left
		shl ch, 3

		or cl, ch		// combine the two nibbles back together and update the current data
		mov al, cl
		pop ecx


		// (#D) reverse bit order
		push ecx
		push edx

		mov ecx, 8	// set a temporary loop to reverse the bits order

		REVERSE_LOOP:

			shr al, 1	// shift lsb into the carry flag
			rcl dl, 1	// left rotate through the carry flag, bits will return in reverse order

			loop REVERSE_LOOP	// decrement loop counter until it equals 0

		mov al, dl

		pop edx
		pop ecx


		// (#B) code table swap
		push ecx
		push edx

		// use current byte as an index in the decryption table
		movzx ecx, al
		lea edx, [gDecodeTable]

		mov al, byte ptr[edx + ecx]	// update current data with new value from the decryption table

		pop edx
		pop ecx


		// (#C) invert bits 0, 1, 6, 7
		xor al, 0xC3


		// (#E) rotate left by the last two bits from the previous encrypted byte of data
		push ecx

		// grab the last two bits from the previous encrypted byte of data and rotate the current byte
		mov cl, bl
		and cl, 0x03
		rol al, cl

		pop ecx				

		// exclusive-or the current data with current key value and update the data
		xor al, dl
		mov byte ptr[esi + ecx], al

		// set the temporarily stored value as the previous byte
		mov bl, bh

		inc ecx	// increment the loop variable

		jmp START_LOOP

DONE :
		pop ebx
		pop edi
		pop esi
			

	}

	return;
} // decryptData_02


void decryptData_03(char* data, int sized)
{
	__asm
	{
		nop		// REPLACE THIS WITH YOUR DECRYPT CODE FOR MILESTONE #3
	}

	return;
} // decryptData_03


// YOU WILL DELETE ALL THIS CODE BELOW WHEN YOU DO YOUR PROJECT - THIS IS GIVING YOU EXAMPLES OF HOW TO 
// ACCESS gPasswordHash AND gKey

//////////////////////////////////////////////////////////////////////////////////////////////////
// EXAMPLE code to show how to access global variables
int decryptData(char *data, int dataLength)
{
	int resulti = 0;

	gdebug1 = 0;					// a couple of global variables that could be used for debugging
	gdebug2 = 0;					// also can have a breakpoint in C code

	// You can not declare any local variables in C, but can use resulti to indicate any errors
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

		mov al,byte ptr [esi+0]				// get first byte of password hash
		mov al,byte ptr [esi+1]				// get 5th byte of password hash
		mov ebx,2
		mov al,byte ptr [esi+ebx]			// get 3rd byte of password hash
		mov al,byte ptr [esi+ebx*2]			// get 5th byte of password hash

		mov ax,word ptr [esi+ebx*2]			// gets 5th and 6th bytes of password hash ( gPasswordHash[4] and gPasswordHash[5] ) into ax
		mov eax,dword ptr [esi+ebx*2]		// gets 4 bytes, as in:  unsigned int X = *( (unsigned int*) &gPasswordHash[4] );

		mov al,byte ptr [gkey+ebx]			// get's 3rd byte of gkey[] data

		mov al,byte ptr [gptrKey+ebx]		// THIS IS INCORRECT - will add the address of the gptrKey global variable (NOT the value that gptrKey holds)

		mov al,byte ptr [esi+0xd];			// access 14th byte in gkey[]: 0, 1, 2 ... d is the 14th byte
		mov edi,data						// Put ADDRESS of first data element into edi
		xor byte ptr [edi+1],al				// Exclusive-or the 2nd byte of data with the 14th element of the keyfile
											// NOTE: Keyfile[14] = 0x21, that value changes the case of a letter and flips the LSB
											// Lowercase "c" = 0x63 becomes capital "B" since 0x63 xor 0x21 = 0x42
	}

	return resulti;
} // decryptData

