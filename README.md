# 🛡️ OPA Policy as Code for CI/CD Security Enforcement

This repository demonstrates how to enforce **Kubernetes** and **Docker security best practices** automatically in a CI/CD pipeline using **Open Policy Agent (OPA)** and **Conftest**.

The goal is to integrate security and compliance early in the software delivery lifecycle — aligning with standards such as **SOC2**, **ISO 27001**, and **DevSecOps** principles.

---

## 🚀 Features

- ✅ Prevent use of `:latest` image tags  
- ✅ Enforce CPU and memory resource requests/limits  
- ✅ Disallow running containers as root  
- ✅ Enforce labeling standards (`team`, `environment`) for traceability  
- ✅ Enforce secure Dockerfile practices (non-root, pinned base image, health checks)  
- ✅ Integrate with CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, etc.)  
- ✅ Supports multiple environments (staging, prod, etc.)

---

## 🏗️ Project Structure

