#ifndef TI_DIAG_H
#define TI_DIAG_H

void ti_diag_init(void);
void ti_diag_install_signal_handlers(void);
void ti_checkpoint(const char *checkpoint);
void ti_log(const char *fmt, ...);

#endif
