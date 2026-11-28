/* wemu_damage.c -- see wemu_damage.h for the rules and their sources. */
#include "wemu_damage.h"

#include <string.h>

/* -- rectangle helpers --------------------------------------------------- */

static bool rect_touches(const WubuRect *a, const WubuRect *b) {
    /* Touching counts as overlapping: two adjacent 1-px lines merge into one rect, which is what a
     * cursor leaving a cell and entering the next one produces. */
    return a->x <= b->x + b->w && b->x <= a->x + a->w &&
           a->y <= b->y + b->h && b->y <= a->y + a->h;
}

static WubuRect rect_union(const WubuRect *a, const WubuRect *b) {
    int x0 = a->x < b->x ? a->x : b->x;
    int y0 = a->y < b->y ? a->y : b->y;
    int x1 = (a->x + a->w) > (b->x + b->w) ? a->x + a->w : b->x + b->w;
    int y1 = (a->y + a->h) > (b->y + b->h) ? a->y + a->h : b->y + b->h;
    WubuRect r = { x0, y0, x1 - x0, y1 - y0 };
    return r;
}

/* Clip to the surface, returning false when nothing is left. An over-reporting rectangle is
 * always allowed (the DAMAGE protocol permits it); an under-reporting one never is. */
static bool rect_clip(WubuRect *r, int sw, int sh) {
    if (r->w <= 0 || r->h <= 0) return false;
    if (r->x >= sw || r->y >= sh) return false;
    if (r->x < 0) { r->w += r->x; r->x = 0; }
    if (r->y < 0) { r->h += r->y; r->y = 0; }
    if (r->x + r->w > sw) r->w = sw - r->x;
    if (r->y + r->h > sh) r->h = sh - r->y;
    return r->w > 0 && r->h > 0;
}

/* -- one frame ----------------------------------------------------------- */

void wemu_damage_reset(WubuDamage *d, int sw, int sh) {
    if (!d) return;
    memset(d, 0, sizeof *d);
    d->surface_w = sw;
    d->surface_h = sh;
}

void wemu_damage_add_all(WubuDamage *d) {
    if (!d) return;
    d->full = true;
    d->count = 0;
}

void wemu_damage_add(WubuDamage *d, int x, int y, int w, int h) {
    if (!d || d->full) return;
    WubuRect r = { x, y, w, h };
    if (!rect_clip(&r, d->surface_w, d->surface_h)) return;

    /* Union with every rectangle it touches, repeating until nothing more merges: one add can
     * bridge two regions that only became adjacent because of it. */
    bool merged = true;
    while (merged) {
        merged = false;
        for (int i = 0; i < d->count; i++) {
            if (!rect_touches(&d->rects[i], &r)) continue;
            r = rect_union(&d->rects[i], &r);
            d->rects[i] = d->rects[--d->count];
            merged = true;
            break;
        }
    }
    /* Same rect as an existing one, or absorbed by it. */
    for (int i = 0; i < d->count; i++) {
        const WubuRect *e = &d->rects[i];
        if (e->x <= r.x && e->y <= r.y && e->x + e->w >= r.x + r.w && e->y + e->h >= r.y + r.h)
            return;
    }

    if (d->count == WEMU_DAMAGE_MAX_RECTS) {
        /* Swiss cheese: a long list of small rects costs more than one big blit. */
        wemu_damage_simplify(d, WEMU_DAMAGE_MAX_RECTS);
    }
    if (d->count < WEMU_DAMAGE_MAX_RECTS) d->rects[d->count++] = r;
    else wemu_damage_add_all(d);
}

void wemu_damage_simplify(WubuDamage *d, int max_rects) {
    if (!d || d->full || d->count <= max_rects) return;
    WubuRect box = d->rects[0];
    for (int i = 1; i < d->count; i++) box = rect_union(&box, &d->rects[i]);
    d->rects[0] = box;
    d->count = 1;
}

void wemu_damage_union(WubuDamage *dst, const WubuDamage *src) {
    if (!dst || !src) return;
    if (src->full) { wemu_damage_add_all(dst); return; }
    for (int i = 0; i < src->count; i++)
        wemu_damage_add(dst, src->rects[i].x, src->rects[i].y, src->rects[i].w, src->rects[i].h);
}

bool wemu_damage_is_empty(const WubuDamage *d) {
    return !d || (!d->full && d->count == 0);
}

long wemu_damage_area(const WubuDamage *d) {
    if (!d) return 0;
    if (d->full) return (long)d->surface_w * d->surface_h;
    long total = 0;
    for (int i = 0; i < d->count; i++) total += (long)d->rects[i].w * d->rects[i].h;
    long cap = (long)d->surface_w * d->surface_h;
    return total > cap ? cap : total;
}

/* -- the ring ------------------------------------------------------------ */

void wemu_damage_ring_init(WubuDamageRing *r, int sw, int sh, int depth) {
    if (!r) return;
    memset(r, 0, sizeof *r);
    r->depth = depth < 1 ? 1 : (depth > WEMU_DAMAGE_RING ? WEMU_DAMAGE_RING : depth);
    r->surface_w = sw;
    r->surface_h = sh;
    for (int i = 0; i < WEMU_DAMAGE_RING; i++) wemu_damage_reset(&r->frames[i], sw, sh);
}

void wemu_damage_ring_add(WubuDamageRing *r, int x, int y, int w, int h) {
    if (!r) return;
    wemu_damage_add(&r->frames[0], x, y, w, h);
}

void wemu_damage_ring_add_all(WubuDamageRing *r) {
    if (!r) return;
    wemu_damage_add_all(&r->frames[0]);
}

void wemu_damage_ring_frame_damage(const WubuDamageRing *r, WubuDamage *out) {
    if (!out) return;
    if (!r) { wemu_damage_add_all(out); return; }
    *out = r->frames[0];
}

void wemu_damage_ring_buffer_damage(const WubuDamageRing *r, int age, WubuDamage *out) {
    if (!out) return;
    if (!r) { wemu_damage_add_all(out); return; }
    wemu_damage_reset(out, r->surface_w, r->surface_h);
    if (age <= 0 || age > r->depth) {          /* unknown contents: repaint everything */
        wemu_damage_add_all(out);
        return;
    }
    for (int i = 0; i < age; i++) wemu_damage_union(out, &r->frames[i]);
}

void wemu_damage_ring_advance(WubuDamageRing *r) {
    if (!r) return;
    for (int i = WEMU_DAMAGE_RING - 1; i > 0; i--) r->frames[i] = r->frames[i - 1];
    wemu_damage_reset(&r->frames[0], r->surface_w, r->surface_h);
}
