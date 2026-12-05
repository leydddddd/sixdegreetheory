/*
 * mini_sim.c — Benign Stripped-Binary Test Target for Six Degrees IDA
 * -------------------------------------------------------------------
 * Compile with stripped symbols to test k-hop landmark propagation in IDA:
 *   gcc -O1 -s mini_sim.c -lm -o mini_sim.exe
 *   clang -O1 -s mini_sim.c -o mini_sim.exe
 *
 * Notice how `apply_damage` has ZERO strings and ZERO library calls of its own:
 * once stripped, it becomes an anonymous `sub_*` function. Six Degrees IDA
 * unmasks it by walking 1-2 hops to its callers/callees (`on_respawn`,
 * `sim_tick`, `save_state`, `update_physics`).
 */

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct {
    float x;          /* +0x00 */
    float y;          /* +0x04 */
    float speed;      /* +0x08 */
    float heading;    /* +0x0C */
    float health;     /* +0x10 */
    float max_health; /* +0x14 */
    int   alive;      /* +0x18 */
    int   gold;       /* +0x1C */
} Entity;

static void save_state(const Entity *e) {
    FILE *fp = fopen("save_state.dat", "wb");
    if (!fp) return;
    fwrite(e, sizeof(Entity), 1, fp);
    fclose(fp);
}

static void on_respawn(Entity *e) {
    printf("[EVENT] Player health reached 0 -> Respawn triggered\n");
    e->health = e->max_health;
    e->alive = 1;
    save_state(e);
}

/* Deliberately has NO strings and NO API calls — pure struct offset math! */
static void apply_damage(Entity *e, float dmg) {
    float hp = e->health - dmg;
    e->health = hp;
    if (hp <= 0.0f) {
        e->alive = 0;
        on_respawn(e);
    }
}

static void update_physics(Entity *e, float dt) {
    e->x += cosf(e->heading) * e->speed * dt;
    e->y += sinf(e->heading) * e->speed * dt;
    float dist = sqrtf(e->x * e->x + e->y * e->y);
    if (dist > 50.0f) {
        e->heading += 1.57f;
    }
}

static void sim_tick(Entity *e, int tick) {
    update_physics(e, 0.05f);
    if (tick % 3 == 0) {
        apply_damage(e, 35.0f);
    }
    printf("[SIM] Tick #%d pos=(%.1f, %.1f) hp=%.1f\n", tick, e->x, e->y, e->health);
}

int main(void) {
    Entity *player = (Entity *)malloc(sizeof(Entity));
    if (!player) return 1;
    player->x = 0.0f;
    player->y = 0.0f;
    player->speed = 4.2f;
    player->heading = 0.35f;
    player->health = 100.0f;
    player->max_health = 100.0f;
    player->alive = 1;
    player->gold = 250;

    for (int t = 1; t <= 12; t++) {
        sim_tick(player, t);
    }

    free(player);
    return 0;
}
