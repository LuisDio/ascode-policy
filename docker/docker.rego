package main

# Rule 1: No root user
deny[msg] {
    line := input[_]
    startswith(line, "USER root")
    msg := "Dockerfile uses root user. Please use a non-root user for better security."
}

# Rule 2: No latest image
deny[msg] {
    line := input[_]
    startswith(line, "FROM")
    contains(line, ":latest")
    msg := sprintf("Dockerfile uses 'latest' tag in FROM line: %s. Use a pinned version.", [line])
}

# Rule 3: Must have a healthcheck
deny[msg] {
    not some i
    line := input[i]
    startswith(line, "HEALTHCHECK")
    msg := "Dockerfile is missing a HEALTHCHECK instruction."
}

# Rule 4: Must have maintainer label (traceability)
deny[msg] {
    not some i
    line := input[i]
    startswith(line, "LABEL maintainer=")
    msg := "Dockerfile must have LABEL maintainer for traceability."
}
