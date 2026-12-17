/* Test sample for the DiE Helper (never executed): a program that carries other programs.
   - payload.rc puts harmless hello builds into its resources: as they are, XOR-ed with one byte, compressed
   - g_slot (in .data) is filled by make_wrapped_samples.py with one more, XOR-ed but with the zero bytes left alone
   - the script also appends an XOR-ed one after the end of the file
   Nothing here decodes or starts them: the sample only holds the data. */
#include <stdio.h>

unsigned char g_slot[0x40000] = "PAYLOAD_SLOT";

int main(void)
{
    printf("slot: %u bytes, first %u\n", (unsigned)sizeof(g_slot), g_slot[0]);
    return 0;
}
