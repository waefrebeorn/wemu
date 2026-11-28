/* wemu_display.h -- WEMU's ONE screen path.
 *
 * The emulator had no display at all: a guest that writes a framebuffer had nowhere to go, and any
 * future VGA / virtio-gpu device would have grown its own blitter. This is the seam every screen
 * update goes through, and it implements the damage rules from the sources in wemu_damage.h:
 *
 *   - level zero: if nothing changed, present NOTHING (the presenter is not called at all);
 *   - frame damage is what changed since the last present; it is what the presenter is told;
 *   - buffer damage (wemu_display_acquire) is what must be REPAINTED into a buffer of a given age,
 *     because with N buffers you do not draw into the one on screen;
 *   - the Swiss-cheese simplification lives in wemu_damage and is applied automatically;
 *   - moving something is "damage, do the thing, damage again": callers mark both rectangles.
 *
 * A guest write path calls wemu_display_fill() (or wemu_display_damage() when it wrote the pixels
 * itself); the host loop calls wemu_display_present(), which returns false when there was nothing
 * to show. The presenter is a callback so the same display serves X11, a headless recorder or a
 * test spy without a second copy of the damage logic.
 */
#ifndef WEMU_DISPLAY_H
#define WEMU_DISPLAY_H

#include <stdbool.h>
#include <stdint.h>

#include "wemu_damage.h"

typedef void (*wemu_presenter_fn)(void *user, const uint32_t *pixels, int w, int h,
                                  const WubuRect *rects, int nrects, bool full);

typedef struct {
    int              w, h;
    uint32_t        *pixels;          /* owned by the display; the guest draws here */
    WubuDamageRing   ring;
    wemu_presenter_fn present;
    void            *user;
    int              buffer_age;      /* age the next presented buffer is expected to have */
    long             frames_presented;
    long             frames_skipped;  /* presents skipped because nothing changed */
} WemuDisplay;

bool wemu_display_init(WemuDisplay *d, int w, int h, wemu_presenter_fn present, void *user);
void wemu_display_free(WemuDisplay *d);

/* The guest wrote pixels: record the damage. Over-reporting is legal; under-reporting is not. */
void wemu_display_damage(WemuDisplay *d, int x, int y, int w, int h);

/* Convenience for emulated devices: write a solid rectangle into the framebuffer and damage it. */
void wemu_display_fill(WemuDisplay *d, int x, int y, int w, int h, uint32_t color);

/* What must be repainted in the buffer we are about to draw into, given its age (1 = presented
 * last frame; 0 or > ring depth = unknown, so everything). Returns the number of rects. */
int wemu_display_acquire(WemuDisplay *d, WubuRect *out, int max_rects, bool *full);

/* Hand the current frame to the presenter. Returns false when nothing changed (no call made). */
bool wemu_display_present(WemuDisplay *d);

#endif /* WEMU_DISPLAY_H */
