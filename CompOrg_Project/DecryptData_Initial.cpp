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

		push esi
		push edi
		push ebx

		mov ebx, dword ptr[gNumRounds]	// outer loop variable will decrement for decryption
		dec ebx		// adjust to [gNumRounds] - 1 to fit the 0-index boundary

OUTER_LOOP :

		cmp ebx, 0		// loop while round count is non-negative
		jl ALL_DONE

		// multiply the round number by 4 
		mov ecx, ebx
		shl ecx, 2

		// set the index based on the number of rounds
		mov esi, dword ptr[gptrPasswordHash]
		xor eax, eax
		mov ah, byte ptr[esi + ecx]
		mov al, byte ptr[esi + ecx + 1]

		// set the hop count based on the number of rounds
		xor edx, edx
		mov dh, byte ptr[esi + ecx + 2]
		mov dl, byte ptr[esi + ecx + 3]

		// if the hop count is 0, set it to 0xFFFF; otherwise, save the calculated value
		cmp edx, 0
		jne HOP_COUNT
		mov edx, 0xFFFF

			HOP_COUNT:		// save round and hop counts

		push ebx
		push edx

		// get the first values for the key and data
		mov edi, dword ptr[gptrKey]
		mov edx, eax
		mov esi, dword ptr[data]

		// set inner loop variable and temporary byte storage to 0
		xor ecx, ecx
		xor ebx, ebx

INNER_LOOP :	// reverse the order and direction of encryption steps

		// exit loop if loop var is greater than sized
		cmp ecx, dword ptr[sized]
		jge INNER_DONE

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
		xor al, byte ptr[edi + edx]
		mov byte ptr[esi + ecx], al

		// update the index for the next iteration's XOR operation
		add edx, dword ptr[esp]
		cmp edx, 65537
		jb HOP_SKIP		// skip the wrap if less than 65537
		sub edx, 65537

	HOP_SKIP:

		// set the temporarily stored value as the previous byte
		mov bl, bh
		inc ecx	// increment the loop variable

		jmp INNER_LOOP

INNER_DONE :

		pop edx
		pop ebx
		dec ebx
		jmp OUTER_LOOP


ALL_DONE :

		pop ebx
		pop edi
		pop esi

	}

	return;
} // decryptData_03
