// Linux test program for the string decoder: texts built on the stack and texts encoded in the data. Never run it:
// it is only scanned
#include <stdio.h>

static const unsigned char g_xor[] = {  // "connect to server failed" xor 0x5A, with its end
    0x39, 0x35, 0x34, 0x34, 0x3F, 0x39, 0x2E, 0x7A, 0x2E, 0x35, 0x7A, 0x29, 0x3F, 0x28, 0x2C, 0x3F, 0x28, 0x7A, 0x3C, 0x3B, 0x33, 0x36, 0x3F, 0x3E, 0x5A};
static const unsigned char g_add[] = {  // "configuration file missing" + 0x21, with its end
    0x84, 0x90, 0x8F, 0x87, 0x8A, 0x88, 0x96, 0x93, 0x82, 0x95, 0x8A, 0x90, 0x8F, 0x41, 0x87, 0x8A, 0x8D, 0x86, 0x41, 0x8E, 0x8A, 0x94, 0x94, 0x8A, 0x8F, 0x88, 0x21};

__attribute__((noinline)) static void show(const unsigned char *pData, int nSize, int nXor, int nSub)
{
    char sText[64];
    for (int i = 0; (i < nSize) && (i < 64); i++) sText[i] = (char)((pData[i] ^ nXor) - nSub);
    puts(sText);
}

int main(void)
{
    volatile char sStack[20];
    sStack[0] = '/'; sStack[1] = 'e'; sStack[2] = 't'; sStack[3] = 'c'; sStack[4] = '/'; sStack[5] = 'p'; sStack[6] = 'a'; sStack[7] = 's';
    sStack[8] = 's'; sStack[9] = 'w'; sStack[10] = 'd'; sStack[11] = 0;
    puts((const char *)sStack);
    show(g_xor, sizeof(g_xor), 0x5A, 0);
    show(g_add, sizeof(g_add), 0, 0x21);
    return 0;
}
