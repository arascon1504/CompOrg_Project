// EncryptData.cpp
//
// This file uses the input data and key information to encrypt the input data
//

#include "Main.h"

void encryptData_01(char* data, int datalength)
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
		mov dl, byte ptr [edi + eax]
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

		inc ecx	// increment the loop variable

		jmp START_LOOP

DONE:
		pop edi
		pop esi
	}

	return;
} // encryptData_01


void encryptData_02(char* data, int datalength)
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

START_LOOP :

		// exit loop if loop var is greater than datalength
		cmp ecx, dword ptr[datalength]
		jge DONE

		// exclusive-or the current data with current key value and update the data
		mov al, byte ptr[esi + ecx]
		xor al, dl


		// (#E) rotate right by the last two bits from the previous encrypted byte of data
		push ecx	// preserve the loop counter

		// grab the last two bits from the previous encrypted byte of data and rotate the current byte
		mov cl, bl
		and cl, 0x03
		ror al, cl

		pop ecx		// restore the loop counter


		// (#C) invert bits 0, 1, 6, 7
		xor al, 0xC3


		// (#B) code table swap
		push ecx	
		push edx

		// use current byte as an index in the encryption table
		movzx ecx, al
		lea edx, [gEncodeTable]

		mov al, byte ptr[edx + ecx]	// update current data with new value from the encryption table

		pop edx		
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


		// (#A) rotate nibbles left
		push ecx	

		mov cl, al
		and cl, 0x77	// isolate the bottom 3 bits of each nibble and rotate
		rol cl, 1

		mov ch, al
		and ch, 0x88	// isolate the top bit of each nibble and rotate
		shr ch, 3

		or cl, ch		// combine the two nibbles back together and update the current data
		mov al, cl
		pop ecx			


		// update the data and place the last byte of the data into a temporary storage variable
		mov byte ptr[esi + ecx], al
		mov bl, al

		inc ecx	// increment the loop variable

		jmp START_LOOP

DONE :
		pop ebx
		pop edi
		pop esi
		
	}

	return;
} // encryptData_02


void encryptData_03(char* data, int datalength)
{

	__asm
	{

		push esi
		push edi
		push ebx

		xor ebx, ebx	// ebx will serve as the round counter (outer loop variable)
		
OUTER_LOOP:

		cmp ebx, dword ptr[gNumRounds]		// loop while round count is less than numRounds
		jge ALL_DONE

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

	INNER_LOOP :

			// exit loop if loop var is greater than datalength
			cmp ecx, dword ptr[datalength]
			jge INNER_DONE

			// exclusive-or the current data with current key value and update the data
			mov al, byte ptr[esi + ecx]
			xor al, byte ptr[edi + edx]

			// update the index for the next iteration's XOR operation
			add edx, dword ptr[esp]
			cmp edx, 65537
			jb HOP_SKIP		// skip the wrap if less than 65537, immediately begin the coded encryption
			sub edx, 65537

		HOP_SKIP:

			// (#E) rotate right by the last two bits from the previous encrypted byte of data
			push ecx	// preserve the loop counter

			// grab the last two bits from the previous encrypted byte of data and rotate the current byte
			mov cl, bl
			and cl, 0x03
			ror al, cl

			pop ecx		// restore the loop counter


			// (#C) invert bits 0, 1, 6, 7
			xor al, 0xC3


			// (#B) code table swap
			push ecx
			push edx

			// use current byte as an index in the encryption table
			movzx ecx, al
			lea edx, [gEncodeTable]

			mov al, byte ptr[edx + ecx]	// update current data with new value from the encryption table

			pop edx
			pop ecx


			// (#D) reverse bit order
			push ecx
			push edx

			mov ecx, 8	// set a temporary loop counter to reverse the bits order

	REVERSE_LOOP:

			shr al, 1	// shift lsb into the carry flag
			rcl dl, 1	// left rotate through the carry flag, bits will return in reverse order

			loop REVERSE_LOOP	// decrement loop counter until it equals 0

			mov al, dl

			pop edx
			pop ecx


			// (#A) rotate nibbles left
			push ecx

			mov cl, al
			and cl, 0x77	// isolate the bottom 3 bits of each nibble and rotate
			rol cl, 1

			mov ch, al
			and ch, 0x88	// isolate the top bit of each nibble and rotate
			shr ch, 3

			or cl, ch		// combine the two nibbles back together and update the current data
			mov al, cl
			pop ecx


			// update the data and place the last byte of the data into a temporary storage variable
			mov byte ptr[esi + ecx], al
			mov bl, al

			inc ecx	// increment the loop variable

			jmp INNER_LOOP

	INNER_DONE :

				pop edx
				pop ebx
				inc ebx
				jmp OUTER_LOOP

	ALL_DONE :
			pop ebx
			pop edi
			pop esi

	}

	return;
} // encryptData_03
