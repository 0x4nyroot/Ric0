/*
 * Thread Pool Yönetimi
 * thread_pool.h
 * V2 — Çok iş parçacıklı sunucu altyapısı.
 * Her yeni istemci bağlantısı bu havuzdaki bir worker thread'e atanır.
 */

#ifndef THREAD_POOL_H
#define THREAD_POOL_H

#include <pthread.h>
#include <stddef.h>

/* ── Görev (Task) Tanımı ──────────────────────────────────────────────── */

/*
 * Her görev, bir fonksiyon pointer'ı ve o fonksiyona verilecek argümandan
 * oluşur. Bağlı liste düğümü olarak kuyrukta tutulur.
 * accept() sonrası yeni bir client geldi
 
 */
typedef struct task_node {
    void (*task_func)(void *arg);   /* Çalıştırılacak fonksiyon           */
    void *task_arg;                 /* Fonksiyona geçirilecek parametre   */
    struct task_node *next;         /* Kuyruktaki sonraki görev           */
} task_node_t;

/* ── Thread Pool Tanımı ───────────────────────────────────────────────── */

typedef struct {
    pthread_t       *threads;       /* Worker thread dizisi               */
    int              thread_count;  /* Havuzdaki thread sayısı            */

    task_node_t     *queue_head;    /* Görev kuyruğunun başı              */
    task_node_t     *queue_tail;    /* Görev kuyruğunun sonu              */
    int              queue_size;    /* Kuyrukta bekleyen görev sayısı     */

    pthread_mutex_t  queue_lock;    /* Kuyruk erişimi için kilit          */
    pthread_cond_t   queue_cond;    /* "Yeni görev var" sinyali           */

    int              shutdown;      /* 1 = pool kapanıyor, thread'ler çık */
} thread_pool_t;

/* ── API ──────────────────────────────────────────────────────────────── */

/*
 * thread_pool_create — Yeni bir thread pool oluşturur.
 *
 * @param max_threads  Havuzda oluşturulacak worker thread sayısı
 * @return             Başarılı ise pool pointer'ı, hata durumunda NULL
 *
 * Örnek:
 *   thread_pool_t *pool = thread_pool_create(THREAD_POOL_SIZE);
 */
thread_pool_t *thread_pool_create(int max_threads);

/*
 * thread_pool_submit — Havuza yeni bir görev ekler.
 *
 * Görev kuyruğa eklenir ve bekleyen bir worker thread uyandırılır.
 * Pool kapanıyorsa (shutdown=1) görev kabul edilmez.
 *
 * @param pool       Hedef thread pool
 * @param task_func  Çalıştırılacak fonksiyon (void (*)(void *))
 * @param task_arg   Fonksiyona geçirilecek argüman
 * @return           0 = başarılı, -1 = hata
 */
int thread_pool_submit(thread_pool_t *pool, void (*task_func)(void *), void *task_arg);

/*
 * thread_pool_destroy — Pool'u düzgünce kapatır.
 *
 * 1. shutdown flag'ini set eder
 * 2. Bekleyen tüm thread'leri uyandırır (broadcast)
 * 3. Tüm thread'leri pthread_join ile bekler
 * 4. Kuyruktaki kalan görevleri serbest bırakır
 * 5. Mutex ve condition variable'ı destroy eder
 * 6. Pool belleğini free eder
 *
 * @param pool  Kapatılacak thread pool
 */
void thread_pool_destroy(thread_pool_t *pool);

#endif /* THREAD_POOL_H */
