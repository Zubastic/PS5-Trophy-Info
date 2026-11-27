/*
 * Trophy Info - install the PS5 home-screen web launcher tile.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <ps5/kernel.h>

#include "sdk_lock.h"
#include "ti_app_installer.h"
#include "ti_diag.h"
#include "ti_notify.h"

#define TI_APP_ROOT "/user/app"
#define TI_APP_PARENT TI_APP_ROOT "/"
#define TI_DATA_ROOT "/data"
#define TI_DATA_DIR "/data/TrophyInfo"
#define TI_MARKER_PATH TI_DATA_DIR "/launcher.ok"
#define TI_SETTINGS_PATH TI_DATA_DIR "/settings.json"
#define TI_INSTALL_MARKER "trophy-info-launcher-v1\n"
#define TI_APPINST_MODULE "libSceAppInstUtil.sprx"
#define TI_APPINST_PATH "/system/common/lib/libSceAppInstUtil.sprx"
#define TI_USER_SERVICE_MODULE "libSceUserService.sprx"
#define TI_USER_SERVICE_PATH "/system/common/lib/libSceUserService.sprx"
#define TI_NETCTL_MODULE "libSceNetCtl.sprx"
#define TI_NETCTL_PATH "/system/common/lib/libSceNetCtl.sprx"
#define TI_NID_INSTALL_TITLE_DIR "Wudg3Xe3heE"

#define INCASSET(name, file)                                                   \
  __asm__(".section .rodata\n"                                                 \
          ".global " #name "\n"                                                \
          ".global " #name "_size\n"                                           \
          ".align 16\n" #name ":\n"                                            \
          ".incbin \"" file "\"\n.L" #name "_end:\n" #name "_size:\n"          \
          ".quad .L" #name "_end - " #name "\n"                                \
          ".previous\n");                                                      \
  extern const uint8_t name[];                                                 \
  extern const size_t name##_size

INCASSET(ti_launcher_param_json, "assets-app/param.json");
/* English-only tile manifest - "tile_lang" setting swaps the
 * localized titleName table for a single en-US entry */
INCASSET(ti_launcher_param_json_en, "assets-app/param-en.json");
/* Programs-menu tile manifests - the "tile_section" setting swaps the
 * Games-section manifests (applicationCategoryType 0) for these
 * (65536, the shape dump-forge's tile uses) */
INCASSET(ti_launcher_param_json_app, "assets-app/param-app.json");
INCASSET(ti_launcher_param_json_app_en, "assets-app/param-app-en.json");
INCASSET(ti_launcher_icon0_png, "assets-app/icon0.png");

/* Web app settings globals (ti_app_installer.h contract; load/save
 * live further down): "tile" 1 = install the launcher tile (default),
 * "tile_lang" 0 = localized tile title (default), 1 = English-only,
 * "tile_section" 0 = Games section (default), 1 = programs menu. */
static int g_set_tile = 1;
static int g_set_tile_lang = 0;
static int g_set_tile_section = 0;
static int g_set_loaded = 0;

typedef int (*app_install_title_dir_fn)(const char *, const char *, void *);
typedef int (*appinst_initialize_fn)(void);
typedef int (*appinst_install_all_fn)(void *);
typedef int (*appinst_uninstall_fn)(const char *);
typedef int (*netctl_init_fn)(void);
typedef int (*user_service_initialize_fn)(void *);

int sceKernelLoadStartModule(const char *, size_t, const void *, uint32_t,
                             void *, int *);

typedef struct appinst_api {
  appinst_initialize_fn      initialize;
  app_install_title_dir_fn install_title_dir;
  appinst_install_all_fn     install_all;
  appinst_uninstall_fn       uninstall;
} appinst_api_t;

static pthread_mutex_t g_launcher_start_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_launcher_install_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_launcher_started = 0;

/* Bug B diagnostics: the launcher thread of the first
 * deployment vanished between "launcher started" and the first log after
 * a module resolve - the watchdog needs to know WHERE it is.  The stage
 * is set BEFORE each step (stage = step about to run / possibly stuck
 * in):
 *   1 = thread started        2 = netctl resolve/init
 *   3 = user service resolve  4 = appinst install
 *   5 = launcher complete */
static volatile int g_launcher_stage = 0;

int
ti_launcher_stage(void) {
  return g_launcher_stage;
}

static const uint8_t g_install_marker[] = TI_INSTALL_MARKER;

static int
resolve_module_handle(const char *module, const char *path, uint32_t *handle) {
  /* pre-call log: the post-call log never fires when the
   * SDK pipe primitive hangs INSIDE the call - the launcher hang of the
   * first deployment was invisible between two logs       */
  ti_log("launcher resolving %s", module);
  int rc = ti_sdk_dynlib_handle(-1, module, handle);
  if(rc == 0) return 0;

  if(path && path[0]) {
    ti_log("launcher loading %s", path);
    int load_rc = sceKernelLoadStartModule(path, 0, NULL, 0, NULL, NULL);
    ti_log("launcher load module %s rc=0x%08x", path, (unsigned)load_rc);
    if(load_rc > 0) {
      *handle = (uint32_t)load_rc;
      return 0;
    }

    rc = ti_sdk_dynlib_handle(-1, module, handle);
    if(rc == 0) return 0;
  }

  return rc;
}

static int
resolve_module_nid(const char *module, const char *path, const char *nid,
                   void **out) {
  uint32_t handle = 0;
  void *addr = NULL;

  if(out) *out = NULL;
  if(!module || !nid || !out) return -1;

  int rc = resolve_module_handle(module, path, &handle);
  if(rc != 0) return rc;

  addr = (void *)ti_sdk_dynlib_resolve(-1, handle, nid);
  if(!addr) return -2;

  *out = addr;
  return 0;
}

static int
resolve_module_symbol(const char *module, const char *path, const char *symbol,
                      void **out) {
  uint32_t handle = 0;
  void *addr = NULL;

  if(out) *out = NULL;
  if(!module || !symbol || !out) return -1;

  int rc = resolve_module_handle(module, path, &handle);
  if(rc != 0) return rc;

  addr = (void *)ti_sdk_dynlib_dlsym(-1, handle, symbol);
  if(!addr) return -2;

  *out = addr;
  return 0;
}

static void
resolve_appinst(appinst_api_t *api) {
  memset(api, 0, sizeof(*api));

  int init_rc = resolve_module_symbol(TI_APPINST_MODULE, TI_APPINST_PATH,
                                      "sceAppInstUtilInitialize",
                                      (void **)&api->initialize);
  int title_rc = resolve_module_nid(TI_APPINST_MODULE, TI_APPINST_PATH,
                                    TI_NID_INSTALL_TITLE_DIR,
                                    (void **)&api->install_title_dir);
  int all_rc = resolve_module_symbol(TI_APPINST_MODULE, TI_APPINST_PATH,
                                     "sceAppInstUtilAppInstallAll",
                                     (void **)&api->install_all);
  int uninstall_rc = resolve_module_symbol(TI_APPINST_MODULE, TI_APPINST_PATH,
                                           "sceAppInstUtilAppUnInstall",
                                           (void **)&api->uninstall);

  ti_log("launcher resolve AppInst init=%s rc=0x%08x titleDir=%s rc=0x%08x "
         "installAll=%s rc=0x%08x uninstall=%s rc=0x%08x",
         api->initialize ? "ok" : "missing", (unsigned)init_rc,
         api->install_title_dir ? "ok" : "missing", (unsigned)title_rc,
         api->install_all ? "ok" : "missing", (unsigned)all_rc,
         api->uninstall ? "ok" : "missing", (unsigned)uninstall_rc);
}

static int
probe_dir_writable(const char *dir) {
  char probe[256];
  int n = snprintf(probe, sizeof(probe), "%s/.ti_launcher_write_probe", dir);
  if(n < 0 || (size_t)n >= sizeof(probe)) return 0;

  int fd = open(probe, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if(fd < 0) return 0;

  close(fd);
  unlink(probe);
  return 1;
}

static int
mkdir_if_needed(const char *path) {
  if(mkdir(path, 0755) == 0) return 0;
  return errno == EEXIST ? 0 : -1;
}

static void
unlink_if_exists(const char *path) {
  if(unlink(path) != 0 && errno != ENOENT) {
    ti_log("launcher remove unlink %s failed errno=%d", path, errno);
  }
}

static void
rmdir_if_exists(const char *path) {
  if(rmdir(path) != 0 && errno != ENOENT) {
    ti_log("launcher remove rmdir %s failed errno=%d", path, errno);
  }
}

static int
write_file(const char *path, const uint8_t *data, size_t size) {
  FILE *file = fopen(path, "wb");
  if(!file) return -1;

  size_t written = fwrite(data, 1, size, file);
  int close_rc = fclose(file);

  return (written == size && close_rc == 0) ? 0 : -1;
}

static int
ensure_data_dir(void) {
  if(mkdir_if_needed(TI_DATA_ROOT) != 0) return -1;
  return mkdir_if_needed(TI_DATA_DIR);
}

/* The param.json manifest decides the home-screen section:
 * applicationCategoryType 0 = the Games section, 65536 = the
 * programs menu (the shape dump-forge's tile registers with).
 * tile_lang picks the localized or the English-only title table
 * on top of that. */
static void
pick_launcher_manifest(const uint8_t **data, size_t *size) {
  if(g_set_tile_section) {
    *data = g_set_tile_lang ? ti_launcher_param_json_app_en
                            : ti_launcher_param_json_app;
    *size = g_set_tile_lang ? ti_launcher_param_json_app_en_size
                            : ti_launcher_param_json_app_size;
    return;
  }
  *data = g_set_tile_lang ? ti_launcher_param_json_en
                          : ti_launcher_param_json;
  *size = g_set_tile_lang ? ti_launcher_param_json_en_size
                          : ti_launcher_param_json_size;
}

static int
install_app(const appinst_api_t *api, const char *title_id, const char *dir) {
  if(api->install_title_dir) {
    int err = api->install_title_dir(title_id, dir, NULL);
    if(err == 0) return 0;
    ti_log("launcher install AppInstallTitleDir failed rc=0x%08x",
           (unsigned)err);
  } else {
    ti_log("launcher install AppInstallTitleDir not resolved");
  }

  if(!api->install_all) {
    return -ENOSYS;
  }

  int err = api->install_all(NULL);
  ti_log("launcher install AppInstallAll rc=0x%08x", (unsigned)err);
  return err;
}

static int
uninstall_launcher_title(const appinst_api_t *api, const char *title_id,
                         const char *label) {
  if(!api->uninstall) {
    ti_log("launcher install remove %s skipped: AppUnInstall missing", label);
    return -ENOSYS;
  }

  int err = api->uninstall(title_id);
  ti_log("launcher install remove %s rc=0x%08x", label, (unsigned)err);
  return err;
}

static void
init_ps5_services(void) {
  int user_prio = 256;
  netctl_init_fn netctl_init = NULL;
  user_service_initialize_fn user_service_initialize = NULL;

  g_launcher_stage = 2;
  int netctl_resolve_rc =
      resolve_module_symbol(TI_NETCTL_MODULE, TI_NETCTL_PATH, "sceNetCtlInit",
                            (void **)&netctl_init);
  if(netctl_init) {
    int netctl_rc = netctl_init();
    ti_log("launcher sceNetCtlInit rc=0x%08x", (unsigned)netctl_rc);
  } else {
    ti_log("launcher sceNetCtlInit skipped resolve rc=0x%08x",
           (unsigned)netctl_resolve_rc);
  }

  g_launcher_stage = 3;
  int user_resolve_rc =
      resolve_module_symbol(TI_USER_SERVICE_MODULE, TI_USER_SERVICE_PATH,
                            "sceUserServiceInitialize",
                            (void **)&user_service_initialize);
  if(user_service_initialize) {
    int user_service_rc = user_service_initialize(&user_prio);
    ti_log("launcher sceUserServiceInitialize rc=0x%08x",
           (unsigned)user_service_rc);
  } else {
    ti_log("launcher sceUserServiceInitialize skipped resolve rc=0x%08x",
           (unsigned)user_resolve_rc);
  }
}

static int
ti_install_app_if_needed(void) {
  appinst_api_t api;
  char app_dir[256];
  char sce_sys_dir[256];
  char param_path[256];
  char icon_path[256];
  const uint8_t *param_data;
  size_t param_size;

  resolve_appinst(&api);

  int user_app_writable = probe_dir_writable(TI_APP_ROOT);
  ti_log("launcher install %s writable=%d", TI_APP_ROOT,
         user_app_writable);

  snprintf(app_dir, sizeof(app_dir), TI_APP_ROOT "/%s",
           TROPHY_INFO_LAUNCHER_TITLE_ID);
  snprintf(sce_sys_dir, sizeof(sce_sys_dir), "%s/sce_sys", app_dir);
  snprintf(param_path, sizeof(param_path), "%s/param.json", sce_sys_dir);
  snprintf(icon_path, sizeof(icon_path), "%s/icon0.png", sce_sys_dir);

  if(!api.initialize) {
    ti_log("launcher install AppInst initialize missing");
    ti_notify_message("Home tile setup failed", "Use web UI");
    return -1;
  }

  int err = api.initialize();
  if(err) {
    ti_log("launcher install sceAppInstUtilInitialize failed rc=0x%08x",
           (unsigned)err);
    ti_notify_message("Home tile setup failed", "Use web UI");
    return -1;
  }

  uninstall_launcher_title(&api, TROPHY_INFO_LAUNCHER_TITLE_ID,
                           "Trophy Info tile");

  if(mkdir_if_needed(app_dir) != 0 || mkdir_if_needed(sce_sys_dir) != 0) {
    ti_log("launcher install mkdir failed errno=%d", errno);
    ti_notify_message("Home tile setup failed", "Use web UI");
    return -1;
  }

  pick_launcher_manifest(&param_data, &param_size);
  if(write_file(param_path, param_data, param_size) != 0) {
    ti_log("launcher install failed writing %s errno=%d", param_path, errno);
    ti_notify_message("Home tile setup failed", "Use web UI");
    return -1;
  }

  if(write_file(icon_path, ti_launcher_icon0_png,
                ti_launcher_icon0_png_size) != 0) {
    ti_log("launcher install failed writing %s errno=%d", icon_path, errno);
    ti_notify_message("Home tile setup failed", "Use web UI");
    return -1;
  }

  err = install_app(&api, TROPHY_INFO_LAUNCHER_TITLE_ID, TI_APP_PARENT);
  if(err) {
    ti_log("launcher install install_app failed rc=0x%08x", (unsigned)err);
    ti_notify_message("Home tile setup failed", "Use web UI");
    return -1;
  }

  if(ensure_data_dir() != 0) {
    ti_log("launcher install warning failed creating %s errno=%d",
           TI_DATA_DIR, errno);
  } else if(write_file(TI_MARKER_PATH, g_install_marker,
                       sizeof(g_install_marker) - 1) != 0) {
    ti_log("launcher install warning failed writing %s errno=%d",
           TI_MARKER_PATH, errno);
  }

  return 1;
}

int
ti_launcher_remove(void) {
  appinst_api_t api;
  char app_dir[256];
  char sce_sys_dir[256];
  char param_path[256];
  char icon_path[256];
  int rc = 0;

  pthread_mutex_lock(&g_launcher_install_lock);

  init_ps5_services();
  resolve_appinst(&api);

  if(!api.initialize) {
    ti_log("launcher remove AppInst initialize missing");
    rc = -1;
    goto out;
  }

  int err = api.initialize();
  if(err) {
    ti_log("launcher remove sceAppInstUtilInitialize failed rc=0x%08x",
           (unsigned)err);
    rc = -1;
    goto out;
  }

  err = uninstall_launcher_title(&api, TROPHY_INFO_LAUNCHER_TITLE_ID,
                                 "Trophy Info tile");
  if(err && err != -ENOSYS) {
    rc = err;
  }

  snprintf(app_dir, sizeof(app_dir), TI_APP_ROOT "/%s",
           TROPHY_INFO_LAUNCHER_TITLE_ID);
  snprintf(sce_sys_dir, sizeof(sce_sys_dir), "%s/sce_sys", app_dir);
  snprintf(param_path, sizeof(param_path), "%s/param.json", sce_sys_dir);
  snprintf(icon_path, sizeof(icon_path), "%s/icon0.png", sce_sys_dir);

  unlink_if_exists(TI_MARKER_PATH);
  unlink_if_exists(param_path);
  unlink_if_exists(icon_path);
  rmdir_if_exists(sce_sys_dir);
  rmdir_if_exists(app_dir);

  ti_log("launcher remove complete rc=0x%08x", (unsigned)rc);

out:
  /* allow a later ti_launcher_start() to run the install thread
   * again - without this reset a tile removed and re-enabled within the
   * same payload session (tile toggle, tile language change) never came
   * back until a payload restart */
  pthread_mutex_lock(&g_launcher_start_lock);
  g_launcher_started = 0;
  pthread_mutex_unlock(&g_launcher_start_lock);
  pthread_mutex_unlock(&g_launcher_install_lock);
  return rc;
}

static void *
launcher_thread(void *arg) {
  (void)arg;

  ti_log("launcher started after web server");
  g_launcher_stage = 1;

  pthread_mutex_lock(&g_launcher_install_lock);
  init_ps5_services();
  g_launcher_stage = 4;
  int app_install_status = ti_install_app_if_needed();
  pthread_mutex_unlock(&g_launcher_install_lock);
  g_launcher_stage = 5;
  if(app_install_status >= 0) {
    ti_log("launcher ready rc=%d", app_install_status);
  } else {
    ti_log("launcher skipped rc=%d, web server remains available",
           app_install_status);
    ti_notify_message("Home tile skipped", "Use web UI");
  }

  return NULL;
}

int
ti_launcher_start(void) {
  pthread_mutex_lock(&g_launcher_start_lock);
  if(g_launcher_started) {
    pthread_mutex_unlock(&g_launcher_start_lock);
    return 0;
  }
  g_launcher_started = 1;
  pthread_mutex_unlock(&g_launcher_start_lock);

  pthread_t thread;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  int rc = pthread_create(&thread, &attr, launcher_thread, NULL);
  pthread_attr_destroy(&attr);
  if(rc != 0) {
    /* allow a later ti_launcher_start() call to retry */
    pthread_mutex_lock(&g_launcher_start_lock);
    g_launcher_started = 0;
    pthread_mutex_unlock(&g_launcher_start_lock);
    ti_log("launcher skipped: pthread_create rc=%d", rc);
    ti_notify_message("Home tile skipped", "Use web UI");
    return -1;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Web app settings: /data/TrophyInfo/settings.json - app-level prefs
 * kept apart from the engine profile config.json.  Keys:
 *   "tile"     1 = install the home-screen launcher tile (default;
 *              the historic always-install behavior)
 *   "tile_lang" 0 = localized tile title (24 languages, default),
 *              1 = English-only title
 *   "tile_section" 0 = Games section (default), 1 = programs menu
 * Atomic tmp+rename like the engine config. (The globals live at the
 * top of the file - the install path reads g_set_tile_lang and
 * g_set_tile_section.) */

int
ti_settings_tile(void) {
  return g_set_loaded ? g_set_tile : 1;
}

int
ti_settings_tile_lang(void) {
  return g_set_loaded ? g_set_tile_lang : 0;
}

int
ti_settings_tile_section(void) {
  return g_set_loaded ? g_set_tile_section : 0;
}

static int
ti_settings_save(void) {
  char tmp[256];
  snprintf(tmp, sizeof(tmp), "%s.tmp", TI_SETTINGS_PATH);
  FILE *f = fopen(tmp, "w");
  if(!f) {
    ti_log("settings save failed %s errno=%d", tmp, errno);
    return -1;
  }
  fprintf(f, "{ \"tile\": %d, \"tile_lang\": %d, \"tile_section\": %d }\n",
          g_set_tile ? 1 : 0, g_set_tile_lang ? 1 : 0,
          g_set_tile_section ? 1 : 0);
  if(fclose(f) != 0 || rename(tmp, TI_SETTINGS_PATH) != 0) {
    ti_log("settings save rename failed errno=%d", errno);
    unlink(tmp);
    return -1;
  }
  return 0;
}

int
ti_settings_load(void) {
  if(ensure_data_dir() != 0) {
    ti_log("settings load warning: cannot create %s errno=%d",
           TI_DATA_DIR, errno);
  }
  g_set_tile = 1;      /* default: historic always-install behavior */
  g_set_tile_lang = 0; /* default: localized tile title             */
  g_set_tile_section = 0; /* default: the Games section             */
  g_set_loaded = 1;

  FILE *f = fopen(TI_SETTINGS_PATH, "r");
  if(!f) {
    /* missing file = defaults; write it so the user can hand-edit */
    ti_settings_save();
    return 0;
  }
  char buf[512];
  size_t n = fread(buf, 1, sizeof(buf) - 1, f);
  fclose(f);
  buf[n] = 0;

  const char *key = strstr(buf, "\"tile\"");
  if(key) {
    const char *colon = strchr(key, ':');
    if(colon) {
      long v = strtol(colon + 1, NULL, 10);
      g_set_tile = (v != 0);
      ti_log("settings loaded: tile=%d", g_set_tile);
    }
  }
  /* "tile_lang" - 0 = localized tile title (default), 1 =
   * English-only; the strstr anchor must not match inside "tile_lang",
   * hence the explicit key scan after the "tile" one */
  key = strstr(buf, "\"tile_lang\"");
  if(key) {
    const char *colon = strchr(key, ':');
    if(colon) {
      long v = strtol(colon + 1, NULL, 10);
      g_set_tile_lang = (v != 0);
      ti_log("settings loaded: tile_lang=%d", g_set_tile_lang);
    }
  }
  /* "tile_section" - 0 = the Games section (default), 1 = the
   * programs menu.  Like above, the quoted anchors cannot collide:
   * "tile" ends at its closing quote, the longer keys continue with
   * an underscore after it */
  key = strstr(buf, "\"tile_section\"");
  if(key) {
    const char *colon = strchr(key, ':');
    if(colon) {
      long v = strtol(colon + 1, NULL, 10);
      g_set_tile_section = (v != 0);
      ti_log("settings loaded: tile_section=%d", g_set_tile_section);
    }
  }
  return 0;
}

int
ti_settings_set_tile(int on, int *out_removed) {
  if(out_removed) *out_removed = 0;
  if(!g_set_loaded) ti_settings_load();
  g_set_tile = on ? 1 : 0;
  ti_settings_save();
  ti_log("settings: tile=%d", g_set_tile);

  if(g_set_tile) {
    ti_launcher_start(); /* no-op when already installed/started */
    return 0;
  }
  if(!ti_launcher_installed()) return 0;
  if(ti_launcher_remove() == 0 && out_removed) *out_removed = 1;
  return 0;
}

/* switch the tile title language (0 = localized 24-language
 * manifest, 1 = English-only).  The manifest is written at install
 * time, so a change while the tile is installed forces a reinstall
 * (remove + install) - the PS5 home screen caches the title table
 * otherwise.  *out_reinstalled reports that a reinstall ran. */
int
ti_settings_set_tile_lang(int en, int *out_reinstalled) {
  if(out_reinstalled) *out_reinstalled = 0;
  if(!g_set_loaded) ti_settings_load();
  en = en ? 1 : 0;
  if(g_set_tile_lang == en) return 0; /* no change */
  g_set_tile_lang = en;
  ti_settings_save();
  ti_log("settings: tile_lang=%d", g_set_tile_lang);

  if(!ti_launcher_installed()) return 0; /* applied on the next install */
  if(ti_launcher_remove() != 0) return -1;
  if(ti_launcher_start() != 0) return -1;
  if(out_reinstalled) *out_reinstalled = 1;
  return 0;
}

/* move the tile between the home-screen sections (0 = the Games
 * section, 1 = the programs menu).  The category lives in the
 * manifest written at install time, so a change with the tile
 * installed forces the same remove + install reinstall as the
 * language switch.  *out_reinstalled reports that a reinstall ran. */
int
ti_settings_set_tile_section(int apps, int *out_reinstalled) {
  if(out_reinstalled) *out_reinstalled = 0;
  if(!g_set_loaded) ti_settings_load();
  apps = apps ? 1 : 0;
  if(g_set_tile_section == apps) return 0; /* no change */
  g_set_tile_section = apps;
  ti_settings_save();
  ti_log("settings: tile_section=%d", g_set_tile_section);

  if(!ti_launcher_installed()) return 0; /* applied on the next install */
  if(ti_launcher_remove() != 0) return -1;
  if(ti_launcher_start() != 0) return -1;
  if(out_reinstalled) *out_reinstalled = 1;
  return 0;
}

/* Heuristic "is the tile currently on the home screen": the install
 * marker written after a successful install, or the app directory
 * itself (a manual partial install). */
int
ti_launcher_installed(void) {
  char path[256];
  struct stat sb;
  if(stat(TI_MARKER_PATH, &sb) == 0) return 1;
  snprintf(path, sizeof(path), TI_APP_ROOT "/%s/sce_sys/param.json",
           TROPHY_INFO_LAUNCHER_TITLE_ID);
  return stat(path, &sb) == 0;
}
