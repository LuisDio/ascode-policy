package main

# Rule 1: Disallow 'latest' image tags
deny[msg] {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    endswith(container.image, ":latest")
    msg := sprintf("Deployment %s uses 'latest' image tag, which is not allowed. Use a versioned tag instead.", [input.metadata.name])
}

# Rule 2: Require resource requests and limits
deny[msg] {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    not container.resources.requests.cpu
    msg := sprintf("Deployment %s is missing CPU requests for container %s.", [input.metadata.name, container.name])
}

deny[msg] {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    not container.resources.limits.cpu
    msg := sprintf("Deployment %s is missing CPU limits for container %s.", [input.metadata.name, container.name])
}

deny[msg] {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    not container.resources.requests.memory
    msg := sprintf("Deployment %s is missing Memory requests for container %s.", [input.metadata.name, container.name])
}

deny[msg] {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    not container.resources.limits.memory
    msg := sprintf("Deployment %s is missing Memory limits for container %s.", [input.metadata.name, container.name])
}

# Rule 3: Disallow running as root
deny[msg] {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    securityContext := container.securityContext
    not securityContext.runAsNonRoot
    msg := sprintf("Deployment %s container %s must not run as root.", [input.metadata.name, container.name])
}

# Rule 4: Enforce labels (e.g., for compliance / audit)
deny[msg] {
    input.kind == "Deployment"
    not input.metadata.labels.environment
    msg := sprintf("Deployment %s is missing required 'environment' label.", [input.metadata.name])
}

deny[msg] {
    input.kind == "Deployment"
    not input.metadata.labels.team
    msg := sprintf("Deployment %s is missing required 'team' label.", [input.metadata.name])
}
