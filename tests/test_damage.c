/* wemu_damage_test.c -- the damage rules, including the two that fail silently.
 *
 * The failures this pins:
 *  - a tracker that forgets buffer age leaves stale pixels on the buffer that was not drawn last
 *    frame (flicker nobody can attribute);
 *  - a tracker that never simplifies turns a cursor trail into 200 tiny blits;
 *  - an under-reported rectangle shows old pixels where the screen changed.
 */
#include <stdio.h>
#include <string.h>

#include "wemu_damage.h"

static int g_pass, g_fail;
#define OK(cond, msg) do { \
    if (cond) { g_pass++; printf("  PASS  %s\n", msg); } \
    else { g_fail++; printf("  FAIL  %s\n", msg); } \
} while (0)

static bool rects_equal(const WubuRect *a, int x, int y, int w, int h) {
    return a->x == x && a->y == y && a->w == w && a->h == h;
}

static bool covers(const WubuDamage *d, int x, int y) {
    if (d->full) return true;
    for (int i = 0; i < d->count; i++) {
        const WubuRect *r = &d->rects[i];
        if (x >= r->x && x < r->x + r->w && y >= r->y && y < r->y + r->h) return true;
    }
    return false;
}

int main(void) {
    printf("=== wemu_damage: regions, simplification, buffer age ===\n");

    /* -- accumulation and merging -- */
    {
        WubuDamage d;
        wemu_damage_reset(&d, 100, 100);
        OK(wemu_damage_is_empty(&d), "a fresh region is empty");

        wemu_damage_add(&d, 10, 10, 5, 5);
        OK(d.count == 1 && rects_equal(&d.rects[0], 10, 10, 5, 5), "one add, one rect");

        wemu_damage_add(&d, 20, 20, 5, 5);
        OK(d.count == 2, "two disjoint rects stay two rects");

        wemu_damage_add(&d, 14, 14, 6, 6);   /* 14..20 touches both */

        OK(d.count == 1, "a rect that bridges two others merges all three");
        OK(rects_equal(&d.rects[0], 10, 10, 15, 15), "and the merged rect is their bounding box");

        wemu_damage_add(&d, 12, 12, 2, 2);
        OK(d.count == 1, "damage inside an existing rect does not grow the list");
    }

    /* -- clipping: over-reporting is legal, under-reporting is not -- */
    {
        WubuDamage d;
        wemu_damage_reset(&d, 50, 40);
        wemu_damage_add(&d, -10, -10, 20, 20);
        OK(d.count == 1 && rects_equal(&d.rects[0], 0, 0, 10, 10),
           "a rect crossing the top-left corner is clipped to the surface");

        wemu_damage_add(&d, 45, 35, 100, 100);
        OK(d.count == 2 && rects_equal(&d.rects[1], 45, 35, 5, 5),
           "a rect crossing the bottom-right corner is clipped too");

        int before = d.count;
        wemu_damage_add(&d, 200, 200, 10, 10);
        OK(d.count == before, "a rect entirely off-surface adds nothing");

        wemu_damage_add(&d, 0, 0, 0, 0);
        OK(d.count == before, "a zero-sized rect adds nothing");
    }

    /* -- Swiss cheese -- */
    {
        WubuDamage d;
        wemu_damage_reset(&d, 500, 500);
        for (int i = 0; i < WEMU_DAMAGE_MAX_RECTS; i++)
            wemu_damage_add(&d, i * 20, i * 20, 3, 3);
        OK(d.count <= WEMU_DAMAGE_MAX_RECTS, "the list never exceeds its cap");
        wemu_damage_simplify(&d, 2);
        OK(d.count == 1, "simplifying collapses many rects to one");
        OK(d.rects[0].x == 0 && d.rects[0].y == 0, "the collapsed rect starts at the first one");
        OK(d.rects[0].w >= (WEMU_DAMAGE_MAX_RECTS - 1) * 20 + 3, "and reaches the last one");
        OK(covers(&d, 0, 0) && covers(&d, (WEMU_DAMAGE_MAX_RECTS - 1) * 20, (WEMU_DAMAGE_MAX_RECTS - 1) * 20),
           "the simplified region still covers every original rect");
    }

    /* -- full damage -- */
    {
        WubuDamage d;
        wemu_damage_reset(&d, 80, 60);
        wemu_damage_add_all(&d);
        OK(d.full && wemu_damage_area(&d) == 80 * 60, "add_all covers the whole surface");
        wemu_damage_add(&d, 1, 1, 2, 2);
        OK(d.full && d.count == 0, "adding to a full region keeps it full and cheap");
    }

    /* -- buffer age: the rule that fails silently if it is wrong -- */
    {
        WubuDamageRing r;
        wemu_damage_ring_init(&r, 200, 200, 2);
        WubuDamage out;

        wemu_damage_ring_add(&r, 10, 10, 5, 5);
        wemu_damage_ring_buffer_damage(&r, 1, &out);
        OK(covers(&out, 12, 12), "age 1: the frame being drawn includes this frame's damage");

        wemu_damage_ring_frame_damage(&r, &out);
        OK(covers(&out, 12, 12), "frame damage is the current frame only");

        wemu_damage_ring_advance(&r);            /* frame presented */
        OK(wemu_damage_is_empty(&r.frames[0]), "advance starts a fresh frame");

        wemu_damage_ring_add(&r, 100, 100, 10, 10);
        wemu_damage_ring_buffer_damage(&r, 2, &out);
        OK(covers(&out, 12, 12) && covers(&out, 105, 105),
           "age 2: includes the previous frame's damage as well (the buffer we did not draw last time)");

        wemu_damage_ring_buffer_damage(&r, 3, &out);
        OK(out.full, "an age beyond the ring means unknown contents, so everything is repainted");

        wemu_damage_ring_buffer_damage(&r, 0, &out);
        OK(out.full, "age 0 (unknown) also means full damage");
    }

    /* -- depth 3 accumulates three frames -- */
    {
        WubuDamageRing r;
        wemu_damage_ring_init(&r, 100, 100, 3);
        WubuDamage out;
        wemu_damage_ring_add(&r, 0, 0, 2, 2);   wemu_damage_ring_advance(&r);
        wemu_damage_ring_add(&r, 10, 0, 2, 2);  wemu_damage_ring_advance(&r);
        wemu_damage_ring_add(&r, 20, 0, 2, 2);
        wemu_damage_ring_buffer_damage(&r, 3, &out);
        OK(covers(&out, 1, 1) && covers(&out, 11, 1) && covers(&out, 21, 1),
           "depth 3: all three frames' damage is required for a 3-frame-old buffer");
    }

    printf("=== wemu_damage: %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
