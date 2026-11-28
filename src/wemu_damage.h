/* wemu_damage.h -- the one description of "which pixels changed", with buffer age.
 *
 * Sources for the rules implemented here (read before changing them):
 *   - emersion, "Introduction to damage tracking" (2019): level zero is noticing that nothing
 *     changed and NOT rendering; frame damage vs buffer damage; buffer age; the Swiss-cheese
 *     problem; "damage, do the thing, damage again" for move/resize.
 *   - X.Org DAMAGE protocol 1.1: a region accumulates rectangles and DamageSubtract clears what
 *     has been repaired; raw rectangles may over-report but must never under-report.
 *   - Wayland wl_surface.damage_buffer: damage is the UNION of pending rectangles, and the
 *     compositor clears it as it repaints.
 *
 * Why a ring and not one rectangle: with N buffers you do not draw into the buffer that is on
 * screen, so the region you must repaint is the union of the damage since THAT buffer was last
 * presented (its "age"). A single-rectangle tracker silently leaves stale pixels -- exactly the
 * kind of bug that shows up as flicker and gets blamed on the renderer.
 *
 * Pure C11, no allocations, no I/O: a test drives the whole truth table.
 */
#ifndef WEMU_DAMAGE_H
#define WEMU_DAMAGE_H

#include <stdbool.h>

#define WEMU_DAMAGE_MAX_RECTS 16   /* above this the region is simplified or promoted to full */
#define WEMU_DAMAGE_RING      3    /* buffers in flight (double buffering reports age <= 2) */

typedef struct {
    int x, y, w, h;                /* clipped to the surface; w/h are always > 0 */
} WubuRect;

typedef struct {
    WubuRect rects[WEMU_DAMAGE_MAX_RECTS];
    int      count;
    bool     full;                 /* everything changed: the rects are irrelevant */
    int      surface_w, surface_h;
} WubuDamage;

/* -- one frame's worth of damage ---------------------------------------- */
void wemu_damage_reset(WubuDamage *d, int surface_w, int surface_h);
void wemu_damage_add(WubuDamage *d, int x, int y, int w, int h);   /* clips; unions; promotes */
void wemu_damage_add_all(WubuDamage *d);
void wemu_damage_union(WubuDamage *dst, const WubuDamage *src);
bool wemu_damage_is_empty(const WubuDamage *d);
long wemu_damage_area(const WubuDamage *d);      /* pixels, capped at the surface */

/* Collapse to a bounding box when there are more than max_rects rectangles (Swiss cheese). */
void wemu_damage_simplify(WubuDamage *d, int max_rects);

/* -- a ring of frames, for buffer age ----------------------------------- */
typedef struct {
    WubuDamage frames[WEMU_DAMAGE_RING];   /* frames[0] = the frame being drawn */
    int        depth;                      /* buffers in flight */
    int        surface_w, surface_h;
} WubuDamageRing;

void wemu_damage_ring_init(WubuDamageRing *r, int surface_w, int surface_h, int depth);
void wemu_damage_ring_add(WubuDamageRing *r, int x, int y, int w, int h);
void wemu_damage_ring_add_all(WubuDamageRing *r);

/* What must be repainted in a buffer of this age (1 = the buffer presented last frame). An age
 * of 0 or greater than the ring means the buffer's contents are unknown: full damage. */
void wemu_damage_ring_buffer_damage(const WubuDamageRing *r, int age, WubuDamage *out);

/* The CURRENT frame's damage: what a compositor/presenter is told changed since the last frame. */
void wemu_damage_ring_frame_damage(const WubuDamageRing *r, WubuDamage *out);

/* Call after presenting: the drawn frame becomes history and a fresh empty frame starts. */
void wemu_damage_ring_advance(WubuDamageRing *r);

#endif /* WEMU_DAMAGE_H */
