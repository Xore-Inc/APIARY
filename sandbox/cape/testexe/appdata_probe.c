/* appdata_probe.c (#4106, #4110): a benign test executable for the CAPE "start location: AppData" proof.
 *
 * Its only behaviour: write one marker file that records the path it was started from, and exit 0.
 * No network, no registry, no persistence, no child processes, no reading of anything else.
 * It is built from this file only (build.sh) and runs only in the CAPE sandbox VM; the binary is
 * never committed or copied anywhere else.
 *
 * CAPE's exe package with the option appdata=1 copies the submitted file into the guest user's
 * %APPDATA% and starts it from there. The marker therefore shows where it really ran from:
 *   %TEMP%\apiary-appdata-probe.txt:   "image=<full path of this exe>\nunder_appdata=<0|1>\n"
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    char image[MAX_PATH] = "";
    char appdata[MAX_PATH] = "";
    char temp[MAX_PATH] = "";
    char marker[MAX_PATH + 40];
    int under = 0;
    FILE *f;

    GetModuleFileNameA(NULL, image, sizeof image);
    if (GetEnvironmentVariableA("APPDATA", appdata, sizeof appdata) > 0 && appdata[0] != '\0') {
        size_t n = strlen(appdata);
        under = _strnicmp(image, appdata, n) == 0;
    }
    if (GetTempPathA(sizeof temp, temp) == 0)
        return 1;
    snprintf(marker, sizeof marker, "%sapiary-appdata-probe.txt", temp);
    f = fopen(marker, "w");
    if (f == NULL)
        return 1;
    fprintf(f, "image=%s\nunder_appdata=%d\n", image, under);
    fclose(f);
    return 0;
}
