#ifndef TI_APP_INSTALLER_H
#define TI_APP_INSTALLER_H

#define TROPHY_INFO_LAUNCHER_TITLE_ID "PSTI50001"

int ti_launcher_start(void);
int ti_launcher_remove(void);

/* Bug B diagnostics: current launcher-thread stage (see the stage table
 * in ti_app_installer.c).  0 = the thread never started. */
int ti_launcher_stage(void);

/* Heuristic "is the tile currently on the home screen": the install
 * marker or the app directory itself. */
int ti_launcher_installed(void);

/* Web app settings (/data/TrophyInfo/settings.json): app-level prefs
 * kept apart from the engine profile config.json.  Keys: "tile"
 * (install the home-screen launcher tile; default 1 = the historic
 * always-install behavior), "tile_lang" (0 = localized title, 1 =
 * en-only), "tile_section" (0 = the Games section, 1 = the programs
 * menu). */
int ti_settings_load(void);   /* read settings.json (defaults on error) */
int ti_settings_tile(void);   /* 1 = install the launcher tile         */
int ti_settings_tile_lang(void); /* 0 = localized title, 1 = en-only   */
int ti_settings_tile_section(void); /* 0 = Games section, 1 = programs */
/* move the tile between the home-screen sections (0 = the Games
 * section, 1 = the programs menu).  A change with the tile installed
 * forces a reinstall; *out_reinstalled (optional) reports that. */
int ti_settings_set_tile_section(int apps, int *out_reinstalled);
/* Apply a tile toggle from the web UI: save the setting and install or
 * remove the launcher right away. *out_removed (optional) reports that
 * an installed tile was actually removed. */
int ti_settings_set_tile(int on, int *out_removed);
/* switch the tile title language (0 = localized, 1 = en-only).
 * A change with the tile installed forces a reinstall;
 * *out_reinstalled (optional) reports that. */
int ti_settings_set_tile_lang(int en, int *out_reinstalled);

#endif
