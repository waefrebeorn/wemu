/* test_display.c -- WEMU's screen seam, driven through a presenter spy.
 *
 * The oracle is the CALLBACK, not the pixels: what the presenter was told is exactly what a host
 * window would blit. A display that reports nothing while the guest wrote, or reports the whole
 * screen every frame, both fail here.
 */
#include <stdio.h>
#include <string.h>

#include "wemu_display.h"

static int g_pass, g_fail;
#define OK(cond, msg) do { \
    if (cond) { g_pass++; printf("  PASS  %s\n", msg); } \
    else { g_fail++; printf("  FAIL  %s\n", msg); } \
} while (0)

typedef struct {
    int  calls;
    int  last_rects;
    bool last_full;
    WubuRect last[WEMU_DAMAGE_MAX_RECTS];
    uint32_t first_pixel;
    int  w, h;
} Spy;

static void spy_present(void *user, const uint32_t *px, int w, int h,
                        const WubuRect *rects, int n, bool full) {
    Spy *s = (Spy *)user;
    s->calls++;
    s->last_rects = n;
    s->last_full = full;
    s->w = w; s->h = h;
    s->first_pixel = px ? px[0] : 0;
    for (int i = 0; i < n && i < WEMU_DAMAGE_MAX_RECTS; i++) s->last[i] = rects[i];
}

int main(void) {
    printf("=== wemu_display: present only what changed ===\n");

    WemuDisplay d;
    Spy spy;
    memset(&spy, 0, sizeof spy);
    OK(wemu_display_init(&d, 64, 48, spy_present, &spy), "the display initialises");
    OK(d.pixels != NULL && spy.calls == 0, "and does not present until asked");

    /* -- first frame: the whole screen is new -- */
    OK(wemu_display_present(&d), "the first present happens");
    OK(spy.calls == 1 && spy.last_full, "and it is a full frame (the screen started blank)");
    OK(spy.w == 64 && spy.h == 48, "the presenter is told the surface size");

    /* -- level zero: nothing changed, nothing presented -- */
    OK(!wemu_display_present(&d), "a second present with no changes presents NOTHING");
    OK(spy.calls == 1 && d.frames_skipped == 1,
       "the presenter was not called and the skip is counted");

    /* -- a guest write damages exactly that rect -- */
    wemu_display_fill(&d, 10, 10, 8, 4, 0x00FF00);
    OK(wemu_display_present(&d), "a write makes the next present happen");
    OK(spy.calls == 2 && !spy.last_full, "the frame is partial, not full");
    OK(spy.last_rects == 1 && spy.last[0].x == 10 && spy.last[0].y == 10 &&
       spy.last[0].w == 8 && spy.last[0].h == 4,
       "the presenter is told exactly the rect the guest wrote");

    /* -- two disjoint writes stay two rects -- */
    wemu_display_fill(&d, 40, 30, 4, 4, 0x0000FF);
    wemu_display_fill(&d, 2, 40, 4, 4, 0xFF0000);
    wemu_display_present(&d);
    OK(spy.calls == 3 && spy.last_rects == 2, "two disjoint writes are reported as two rects");

    /* -- clipped writes: damage and pixels agree -- */
    wemu_display_fill(&d, -4, -4, 8, 8, 0x123456);
    wemu_display_present(&d);
    OK(spy.last_rects == 1 && spy.last[0].x == 0 && spy.last[0].y == 0 &&
       spy.last[0].w == 4 && spy.last[0].h == 4,
       "a write crossing the corner is clipped before it is reported");

    int offscreen_calls = spy.calls;
    wemu_display_fill(&d, 100, 100, 8, 8, 0xFFFFFF);
    OK(!wemu_display_present(&d) && spy.calls == offscreen_calls,
       "a write entirely off-screen presents nothing");

    /* -- Swiss cheese: many small writes do not become many blits -- */
    for (int i = 0; i < WEMU_DAMAGE_MAX_RECTS * 3; i++)
        wemu_display_fill(&d, (i % 20) * 3, (i / 20) * 3, 1, 1, 0x0000AA);
    wemu_display_present(&d);
    OK(spy.last_rects <= WEMU_DAMAGE_MAX_RECTS, "scattered writes are simplified, not all reported");

    /* -- buffer age: a buffer we did not draw last frame needs both frames' damage -- */
    {
        WemuDisplay e;
        Spy s2;
        memset(&s2, 0, sizeof s2);
        wemu_display_init(&e, 32, 32, spy_present, &s2);
        wemu_display_present(&e);              /* frame 0: full */
        wemu_display_fill(&e, 4, 4, 2, 2, 1);
        wemu_display_present(&e);              /* frame 1: the 4,4 rect */
        OK(e.buffer_age == 2, "after one present the next buffer has age 2");

        WubuRect need[WEMU_DAMAGE_MAX_RECTS];
        bool full = false;
        int n = wemu_display_acquire(&e, need, WEMU_DAMAGE_MAX_RECTS, &full);
        OK(n >= 1 && !full, "acquire returns the region to repaint, not the whole surface");

        bool covered = false;
        for (int i = 0; i < n; i++)
            if (need[i].x == 4 && need[i].y == 4) covered = true;
        OK(covered, "and it includes the previous frame's damage (the buffer drawn two frames ago)");
        wemu_display_free(&e);
    }

    /* -- pixels actually land, so the presenter has something to blit -- */
    OK(d.pixels[10 * 64 + 10] == 0x00FF00, "the guest's fill is in the framebuffer it presents");

    wemu_display_free(&d);
    OK(d.pixels == NULL, "free releases the framebuffer");

    printf("=== wemu_display: %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
