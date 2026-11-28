/* wemu_display.c -- WEMU's screen seam; the rules live in wemu_damage.c. */
#include "wemu_display.h"

#include <stdlib.h>
#include <string.h>

bool wemu_display_init(WemuDisplay *d, int w, int h, wemu_presenter_fn present, void *user) {
    if (!d || w <= 0 || h <= 0) return false;
    memset(d, 0, sizeof *d);
    d->pixels = calloc((size_t)w * (size_t)h, sizeof(uint32_t));
    if (!d->pixels) return false;
    d->w = w;
    d->h = h;
    d->present = present;
    d->user = user;
    d->buffer_age = 1;                 /* the first frame after init is drawn into a fresh buffer */
    wemu_damage_ring_init(&d->ring, w, h, WEMU_DAMAGE_RING);
    wemu_damage_ring_add_all(&d->ring);   /* the screen starts blank: everything is new */
    return true;
}

void wemu_display_free(WemuDisplay *d) {
    if (!d) return;
    free(d->pixels);
    memset(d, 0, sizeof *d);
}

void wemu_display_damage(WemuDisplay *d, int x, int y, int w, int h) {
    if (!d) return;
    wemu_damage_ring_add(&d->ring, x, y, w, h);
}

void wemu_display_fill(WemuDisplay *d, int x, int y, int w, int h, uint32_t color) {
    if (!d || !d->pixels) return;
    /* Clip once, here, so the damage and the pixels always agree: a fill that damaged a pixel it
     * did not write (or the reverse) is the classic one-pixel ghost. */
    int x0 = x < 0 ? 0 : x;
    int y0 = y < 0 ? 0 : y;
    int x1 = x + w; if (x1 > d->w) x1 = d->w;
    int y1 = y + h; if (y1 > d->h) y1 = d->h;
    if (x1 <= x0 || y1 <= y0) return;

    for (int yy = y0; yy < y1; yy++)
        for (int xx = x0; xx < x1; xx++)
            d->pixels[(size_t)yy * (size_t)d->w + (size_t)xx] = color;

    wemu_display_damage(d, x0, y0, x1 - x0, y1 - y0);
}

int wemu_display_acquire(WemuDisplay *d, WubuRect *out, int max_rects, bool *full) {
    if (!d || !out || max_rects <= 0) return 0;
    WubuDamage need;
    wemu_damage_ring_buffer_damage(&d->ring, d->buffer_age, &need);
    if (full) *full = need.full;
    if (need.full) {
        out[0] = (WubuRect){ 0, 0, d->w, d->h };
        return 1;
    }
    int n = need.count < max_rects ? need.count : max_rects;
    for (int i = 0; i < n; i++) out[i] = need.rects[i];
    return n;
}

bool wemu_display_present(WemuDisplay *d) {
    if (!d || !d->present) return false;
    WubuDamage frame;
    wemu_damage_ring_frame_damage(&d->ring, &frame);
    if (wemu_damage_is_empty(&frame)) {
        /* Level zero: nothing changed, so nothing is presented. This is the whole point -- an
         * idle guest must cost nothing. */
        d->frames_skipped++;
        return false;
    }
    d->present(d->user, d->pixels, d->w, d->h,
               frame.full ? NULL : frame.rects, frame.full ? 0 : frame.count, frame.full);
    d->frames_presented++;
    wemu_damage_ring_advance(&d->ring);
    /* Two buffers in flight: the next frame lands in a buffer that was presented two frames ago. */
    d->buffer_age = 2;
    return true;
}
