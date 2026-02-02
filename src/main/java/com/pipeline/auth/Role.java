package com.pipeline.auth;

import io.javalin.security.RouteRole;

/**
 * Roles for API authorization. Declared on routes via Javalin's RouteRole mechanism.
 */
public enum Role implements RouteRole {
    ANALYST,
    ADMIN
}
