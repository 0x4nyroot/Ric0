/*
 * Thread Pool İmplementasyonu
 * thread_pool.c
 *
 * V2 — Producer-Consumer modeli:
 *   - Ana thread (producer): accept() sonrası görevi kuyruğa ekler
 *   - Worker thread'ler (consumer): kuyruktan görev alıp çalıştırır
 */

#include "../../include/thread_pool.h"
#include "../../include/config.h"
#include <stdlib.h>
#include <stdio.h>

/* ── İç Fonksiyonlar (static) ─────────────────────────────────────────── */

/*
 * worker_routine — Her worker thread bu fonksiyonda döner.
 *
 * Akış:
 *   1. Kuyruğu kilitle
 *   2. Kuyruk boşsa ve pool kapanmıyorsa → condition variable ile bekle
 *   3. Pool kapanıyorsa → çık
 *   4. Kuyruktan bir görev al (dequeue)
 *   5. Kilidi bırak
 *   6. Görevi çalıştır
 *   7. Başa dön
 */


static void *worker_routine(void *arg)
{
    thread_pool_t *pool = (thread_pool_t *)arg;

    while (1) {
        /* ── Kuyruğu kilitle ── */
        pthread_mutex_lock(&pool->queue_lock);

        /* Kuyruk boş ve pool kapanmıyorsa → bekle */
        while (pool->queue_size == 0 && !pool->shutdown) {
            pthread_cond_wait(&pool->queue_cond, &pool->queue_lock);
        }

        /* Pool kapanıyorsa → thread'den çık */
        if (pool->shutdown) {
            pthread_mutex_unlock(&pool->queue_lock);
            pthread_exit(NULL);
        }

        /* ── Kuyruktan görev al (dequeue) ── */
        task_node_t *task = pool->queue_head;
        pool->queue_head = task->next;
        if (pool->queue_head == NULL) {
            pool->queue_tail = NULL;  /* Kuyruk boşaldı */
        }
        pool->queue_size--;

        pthread_mutex_unlock(&pool->queue_lock);

        /* ── Görevi çalıştır ── */
        if (task->task_func) {
            task->task_func(task->task_arg);
        }

        free(task);
    }

    return NULL;
}
/* ── Public API ───────────────────────────────────────────────────────── */
thread_pool_t *thread_pool_create(int max_threads)
{
    if (max_threads <= 0) {
        LOG_ERROR("thread_pool_create: max_threads must be > 0");
        return NULL;
    }

    /* Pool struct'ını oluştur */
    thread_pool_t *pool = (thread_pool_t *)calloc(1, sizeof(thread_pool_t));
    if (!pool) {
        LOG_ERROR("thread_pool_create: calloc failed for pool");
        return NULL;
    }

    pool->thread_count = max_threads;
    pool->queue_head   = NULL;
    pool->queue_tail   = NULL;
    pool->queue_size   = 0;
    pool->shutdown     = 0;

    /* Mutex ve condition variable'ı başlat */
    if (pthread_mutex_init(&pool->queue_lock, NULL) != 0) {
        LOG_ERROR("thread_pool_create: mutex init failed");
        free(pool);
        return NULL;
    }

    if (pthread_cond_init(&pool->queue_cond, NULL) != 0) {
        LOG_ERROR("thread_pool_create: cond init failed");
        pthread_mutex_destroy(&pool->queue_lock);
        free(pool);
        return NULL;
    }

    /* Thread dizisini oluştur */
    pool->threads = (pthread_t *)calloc(max_threads, sizeof(pthread_t));
    if (!pool->threads) {
        LOG_ERROR("thread_pool_create: calloc failed for threads");
        pthread_cond_destroy(&pool->queue_cond);
        pthread_mutex_destroy(&pool->queue_lock);
        free(pool);
        return NULL;
    }

    /* Worker thread'leri başlat */
    for (int i = 0; i < max_threads; i++) {
        if (pthread_create(&pool->threads[i], NULL, worker_routine, pool) != 0) {
            LOG_ERROR("thread_pool_create: pthread_create failed for thread #%d", i);
            /*
             * Hata durumunda zaten oluşturulmuş thread'leri temizle.
             * shutdown flag'i set edip onları uyandır.
             */
            pool->shutdown = 1;
            pthread_cond_broadcast(&pool->queue_cond);
            for (int j = 0; j < i; j++) {
                pthread_join(pool->threads[j], NULL);
            }
            //temizleme 
            free(pool->threads);
            pthread_cond_destroy(&pool->queue_cond);
            pthread_mutex_destroy(&pool->queue_lock);
            free(pool);
            return NULL;
        }
    }
    LOG_INFO("Thread pool created: %d workers ready", max_threads);
    return pool;
}
int thread_pool_submit(thread_pool_t *pool, void (*task_func)(void *), void *task_arg)
{
    if (!pool || !task_func) {
        return -1;
    }

    /* Yeni görev düğümü oluştur */
    task_node_t *new_task = (task_node_t *)malloc(sizeof(task_node_t));
    if (!new_task) {
        LOG_ERROR("thread_pool_submit: malloc failed");
        return -1;
    }

    new_task->task_func = task_func;
    new_task->task_arg  = task_arg;
    new_task->next      = NULL;

    /* Kuyruğa ekle (enqueue) */
    pthread_mutex_lock(&pool->queue_lock);

    if (pool->shutdown) {
        pthread_mutex_unlock(&pool->queue_lock);
        free(new_task);
        return -1;
    }

    if (pool->queue_tail == NULL) {
        /* Kuyruk boştu — hem head hem tail yeni göreve işaret etsin */
        pool->queue_head = new_task;
        pool->queue_tail = new_task;
    } else {
        /* Sona ekle */
        pool->queue_tail->next = new_task;
        pool->queue_tail       = new_task;
    }
    pool->queue_size++;

    /* Bekleyen bir worker'ı uyandır */
    pthread_cond_signal(&pool->queue_cond);
    pthread_mutex_unlock(&pool->queue_lock);

    return 0;
}

void thread_pool_destroy(thread_pool_t *pool)
{
    if (!pool) {
        return;
    }

    LOG_INFO("Thread pool shutting down...");

    /* 1. Shutdown flag'ini set et ve tüm thread'leri uyandır */
    pthread_mutex_lock(&pool->queue_lock);
    pool->shutdown = 1;
    pthread_cond_broadcast(&pool->queue_cond);
    pthread_mutex_unlock(&pool->queue_lock);

    /* 2. Tüm worker thread'lerin bitmesini bekle */
    for (int i = 0; i < pool->thread_count; i++) {
        pthread_join(pool->threads[i], NULL);
    }

    /* 3. Kuyrukta kalan görevleri temizle (varsa) */
    task_node_t *current = pool->queue_head;
    while (current) {
        task_node_t *next = current->next;
        free(current);
        current = next;
    }

    /* 4. Kaynakları serbest bırak */
    pthread_mutex_destroy(&pool->queue_lock);
    pthread_cond_destroy(&pool->queue_cond);
    free(pool->threads);
    free(pool);

    LOG_INFO("Thread pool destroyed");
}
