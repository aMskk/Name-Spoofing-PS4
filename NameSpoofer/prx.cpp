#include <kernel.h> 
#include <net.h> 
#include <pad.h>
#include <user_service.h>
#include <libdbg.h>
#include <sys/mman.h>
#include <sys/dmem.h>
#include <unistd.h> 
#include <np/np_npid.h>
#include <np.h>
#include <system_service.h>
#include <libsysmodule.h>
#include <message_dialog.h>
#include <common_dialog.h>

#include <SceUtils\SceUtils.h>
#pragma comment(lib, "libScePad_stub_weak.a")
#pragma comment(lib, "libSceUserService_stub_weak.a")

enum GameTitle
{
	Minecraft,
	BlackOps3
};

static uint8_t* ebootBaseAddr = NULL;
static uint32_t ebootSize = 0;
static ScePthread starts_thread;
static ScePthread combo_thread;
int padHandle = -1;
volatile bool running = true;
static bool CustomUsername = false;
static char savedUsername[17] = { 0 };

#define MAX_DATA_SEGMENTS 8

struct BaseAddresses
{
	uint8_t* base = nullptr;
	uint64_t size = 0;
	uint8_t* dataSegs[MAX_DATA_SEGMENTS] = {};
	uint64_t dataSizes[MAX_DATA_SEGMENTS] = {};
	int      dataCount = 0;
	uint8_t* dataBase = nullptr;
	uint64_t dataSize = 0;

	BaseAddresses() = default;
	BaseAddresses(uint8_t* b, uint64_t s) : base(b), size(s) {}
};

BaseAddresses GameBaseAddress;

BaseAddresses FindExecutableBase()
{
	SceKernelVirtualQueryInfo info{};
	void* addr = nullptr;

	uint8_t* largest_start = nullptr;
	uint64_t largest_size = 0;

	BaseAddresses result;

	while (sceKernelVirtualQuery(addr, SCE_KERNEL_VQ_FIND_NEXT, &info, sizeof(info)) >= 0)
	{
		addr = (void*)((uint64_t)info.end + 1);
		uint64_t region_size = (uint64_t)info.end - (uint64_t)info.start;

		if (info.protection == 5)
		{
			if (region_size > largest_size)
			{
				largest_start = (uint8_t*)info.start;
				largest_size = region_size;
			}
		}

		if (info.protection == 3 && largest_start != nullptr)
		{
			if ((uint64_t)info.start > (uint64_t)largest_start &&
				region_size >= 0x1000 &&
				result.dataCount < MAX_DATA_SEGMENTS)
			{
				int i = result.dataCount++;
				result.dataSegs[i] = (uint8_t*)info.start;
				result.dataSizes[i] = region_size;

				printf("[Memory] Data[%d] found: 0x%llx | Size: 0x%llx\n",
					i, (uint64_t)info.start, region_size);
			}
		}
	}

	if (!largest_start) {
		printf("[Memory] No executable area found!\n");
		return result;
	}

	result.base = largest_start;
	result.size = largest_size;
	result.dataBase = result.dataCount > 0 ? result.dataSegs[0] : nullptr;
	result.dataSize = result.dataCount > 0 ? result.dataSizes[0] : 0;

	printf("[Memory] Base found: 0x % llx | Size : 0x % llx(%llu MB)\n", (uint64_t)largest_start, largest_size, largest_size >> 20);

	return result;
}

void* FindPattern(const uint8_t* pattern, const char* mask, const char* name)
{
	if (!GameBaseAddress.base || GameBaseAddress.size == 0)
		return nullptr;

	const size_t patternLen = strlen(mask);

	for (uint64_t i = 0; i < GameBaseAddress.size - patternLen; ++i)
	{
		bool found = true;
		for (size_t j = 0; j < patternLen; ++j)
		{
			if (mask[j] != '?' && pattern[j] != GameBaseAddress.base[i + j])
			{
				found = false;
				break;
			}
		}
		if (found)
		{
			void* result = GameBaseAddress.base + i;
			printf("[Pattern] %s found at 0x%llx\n", name, (uint64_t)result);
			return result;
		}
	}

	printf("[Pattern] %s NOT found!\n", name);
	return nullptr;
}

static bool makeWritable(void* addr)
{
	uint64_t page = (uint64_t)addr & ~0xFFFULL;

	SceKernelVirtualQueryInfo info{};
	int qret = sceKernelVirtualQuery((void*)page, 0, &info, sizeof(info));
	if (qret >= 0) {
		printf("[mprotect] page=0x%llx prot=0x%X type=0x%X\n",
			page, info.protection, info.memoryType);
	}
	else {
		printf("[mprotect] VirtualQuery failed: 0x%X\n", qret);
	}

	int ret = sceKernelMprotect((void*)page, 0x1000, 0x3);
	if (ret == 0) return true;
	printf("[mprotect] RW failed (0x%X), try RWX...\n", ret);

	ret = sceKernelMprotect((void*)page, 0x1000, 0x7);
	if (ret == 0) return true;
	printf("[mprotect] RWX failed (0x%X)\n", ret);

	return false;
}

int extract_titleid(const char* buf, size_t size, char* out) {
	const char* key = "TITLE_ID";

	for (size_t i = 0; i < size - 16; i++) {
		if (memcmp(buf + i, key, strlen(key)) == 0) {
			// skip key and metadata until value (heuristique simple)
			for (size_t j = i; j < size - 10; j++) {
				if (buf[j] >= 'A' && buf[j] <= 'Z') {
					if (memcmp(buf + j, "CUSA", 4) == 0 ||
						memcmp(buf + j, "PPSA", 4) == 0 ||
						memcmp(buf + j, "PCSA", 4) == 0) {

						memcpy(out, buf + j, 9);
						out[9] = '\0';
						return 1;
					}
				}
			}
		}
	}
	return 0;
}

const char* detect_region(const char* titleid) {
	if (strncmp(titleid, "CUSA", 4) == 0) return "PS4 (retail US/EU/JP global)";
	if (strncmp(titleid, "CERO", 4) == 0) return "Japan variant (rare naming)";
	if (strncmp(titleid, "PPSA", 4) == 0) return "PS5 title";
	if (strncmp(titleid, "PCSA", 4) == 0) return "PS Vita / legacy format";
	return "Unknown / homebrew / dev build";
}

char* GetTitleID()
{
	FILE* f = fopen("/app0/sce_sys/param.sfo", "rb");
	if (!f) return NULL;

	fseek(f, 0, SEEK_END);
	size_t size = ftell(f);
	rewind(f);

	char* buf = (char*)malloc(size);
	if (!buf) {
		fclose(f);
		return NULL;
	}

	fread(buf, 1, size, f);
	fclose(f);

	char* titleid = (char*)malloc(16);
	if (!titleid) {
		free(buf);
		return NULL;
	}

	titleid[0] = 0;

	if (extract_titleid(buf, size, titleid)) {
		free(buf);
		return titleid; // OK
	}

	free(buf);
	free(titleid);
	return NULL;
}

void getGameBase() {
	SceDbgModule moduleArray[64];
	size_t actualNum = 0;
	if (sceDbgGetModuleList(moduleArray, 64, &actualNum) != SCE_OK) return;

	for (size_t i = 0; i < actualNum; i++) {
		SceDbgModuleInfo info;
		info.size = sizeof(SceDbgModuleInfo);
		if (sceDbgGetModuleInfo(moduleArray[i], &info) != SCE_OK) continue;

		if (strcmp(info.name, "eboot.bin") == 0 && info.numSegments > 0) {
			ebootBaseAddr = (uint8_t*)info.segmentInfo[0].baseAddr;
			ebootSize = info.segmentInfo[0].size;
			printf("eboot.bin | Base 0x%p\n", ebootBaseAddr);
			return;
		}
	}
}

void InitPadHandle() {
	sceKernelUsleep(4000000);
	SceUserServiceUserId userId;
	sceUserServiceGetInitialUser(&userId);

	int tries = 0;
	while (tries < 50) {
		padHandle = scePadGetHandle(userId, SCE_PAD_PORT_TYPE_STANDARD, 0);
		if (padHandle >= 0) {
			printf("[PAD] padHandle OK = %d\n", padHandle);
			Notify("amsk PRX loaded !");
			return;
		}
		sceKernelUsleep(100000);
		tries++;
	}
	printf("[PAD] Failed to get handle after waiting\n");
	printf(" Tool Error  (NO HANDLE)\n");
}

bool LoadUsernameFromFile()
{
	FILE* file = fopen("/app0/name.txt", "r");
	if (!file)
	{
		printf("[ERROR] Impossible d'ouvrir /app0/name.txt\n");
		return false;
	}

	char buffer[256] = { 0 };

	if (!fgets(buffer, sizeof(buffer), file))
	{
		fclose(file);
		printf("[ERROR] Impossible de lire le fichier\n");
		return false;
	}

	fclose(file);

	buffer[strcspn(buffer, "\r\n")] = '\0';

	strncpy(savedUsername, buffer, sizeof(savedUsername) - 1);
	savedUsername[sizeof(savedUsername) - 1] = '\0';

	printf("[INFO] Username chargé : %s\n", savedUsername);
	return true;
}

template<typename T>
bool HookFunction(const uint8_t* pattern, const char* mask, const char* name, T hook, T* original)
{
	uint8_t* stub = (uint8_t*)FindPattern(pattern, mask, name);
	if (!stub)
		return false;

	int32_t offset = *(int32_t*)(stub + 2);
	uint64_t* got = (uint64_t*)(stub + 6 + offset);

	*original = reinterpret_cast<T>(*got);

	if (!makeWritable(got))
		return false;

	*got = reinterpret_cast<uint64_t>(hook);

	return true;
}

void* ComboThread(void* arg)
{
	ScePadData pad;
	sceKernelUsleep(100000);
	bool comboDone = false;
	bool combo0Done = false;
	bool combo1Done = false;
	bool combo2Done = false;
	bool combo3Done = false;
	bool combo4Done = false;
	bool combo5Done = false;
	bool combo6Done = false;
	bool combo7Done = false;

	while (running)
	{
		if (padHandle >= 0 && scePadReadState(padHandle, &pad) >= 0)
		{
			if ((pad.buttons & SCE_PAD_BUTTON_L3) && (pad.buttons & SCE_PAD_BUTTON_R3))
			{
				if (!combo0Done)
				{
					sceSystemServiceLoadExec("/app0/eboot.bin", NULL);
					combo0Done = true;
				}
			}
			else
			{
				combo0Done = false;
			}
		}
		sceKernelUsleep(10000);
	}
	return NULL;
}

int(*fnGetNpId_original)(SceUserServiceUserId userId, SceNpId* npId) = NULL;
int sceNpGetNpIdHook(SceUserServiceUserId userId, SceNpId* npId) {
	int ret = fnGetNpId_original(userId, npId);
	if (ret < 0) return ret;

	memset(npId->handle.data, 0, sizeof(npId->handle.data));
	strncpy(npId->handle.data, savedUsername, 16);
	npId->handle.term = '\0';

	printf("[HOOK] NpId → %s\n", npId->handle.data);
	return ret;
}

void* main_thread(void*)
{
	std::vector<uint8_t> pattern;
	sceKernelSleep(1);
	LoadUsernameFromFile();
	getGameBase();
	GameBaseAddress = FindExecutableBase();

	char* titleId = GetTitleID();
	if (!titleId)
	{
		printf("Failed to get Title ID.\n");
		return 0;
	}
	printf("Title ID: %s\n", titleId);

	if (strcmp(titleId, "CUSA02290") == 0) // Black Ops 3
	{
		pattern = { 0xFF, 0x25, 0xAA, 0x57, 0x3E, 0x00 };
	}
	else if (strcmp(titleId, "CUSA00265") == 0) // Minecraft
	{
		pattern = { 0xFF, 0x25, 0xAA, 0x57, 0x3E, 0x00 };
	}

	free(titleId);

	if (!pattern.empty())
	{
		HookFunction(pattern.data(), "xxxxxx", "sceNpGetNpId", sceNpGetNpIdHook, &fnGetNpId_original);
	}

	sceKernelSleep(10);
	InitPadHandle();
	sceKernelUsleep(100000);
	scePthreadCreate(&combo_thread, NULL, ComboThread, NULL, "ComboThread");
	return 0;
}

extern "C" int module_start(size_t args, const void* argp)
{
	sceKernelLoadStartModule("/app0/sce_module/libcF.prx", 0, NULL, 0, NULL, NULL);
	initNotify();
	Notify("amsk SPRX started");
	scePthreadCreate(&starts_thread, NULL, main_thread, NULL, "amsk");
	return 0;
}

extern "C" int module_stop(size_t args, const void* argp)
{
	running = false;
	scePadClose(padHandle);
	sceUserServiceTerminate();
	return 0;
}