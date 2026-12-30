// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.gnap;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** An interrupted PATCH is a GnapError, and the calling thread keeps its interrupt. */
class HttpInterruptTest {
    @Test
    void anInterruptedPatchKeepsTheThreadsInterrupt() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            entered.countDown();
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException err) {
                Thread.currentThread().interrupt();
            }
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        server.start();
        AtomicReference<Throwable> thrown = new AtomicReference<>();
        AtomicBoolean interrupted = new AtomicBoolean();
        String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/ssf/stream";
        Thread caller = new Thread(() -> {
            try {
                Http.send(url, "PATCH", Map.of("content-type", "application/json"), "{}", null, "ssf");
            } catch (Throwable err) {
                thrown.set(err);
            }
            interrupted.set(Thread.currentThread().isInterrupted());
        }, "patch-caller");
        try {
            caller.start();
            assertTrue(entered.await(10, TimeUnit.SECONDS), "the PATCH reached the server");
            caller.interrupt();
            caller.join(10_000);
            assertFalse(caller.isAlive(), "the interrupted PATCH returned");
            assertTrue(thrown.get() instanceof GnapError, String.valueOf(thrown.get()));
            assertEquals("ssf", ((GnapError) thrown.get()).code);
            assertTrue(thrown.get().getCause() instanceof InterruptedException, String.valueOf(thrown.get().getCause()));
            assertTrue(interrupted.get(), "the thread keeps its interrupt");
        } finally {
            release.countDown();
            server.stop(0);
        }
    }
}
