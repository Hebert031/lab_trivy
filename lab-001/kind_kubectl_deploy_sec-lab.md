# Kind + kubectl + Deploy do app (Dockerfile + Compose + K8s)

Este guia é um passo a passo **prático** para:
1) instalar **kind** e **kubectl** no Linux  
2) criar um cluster local com kind  
3) buildar a imagem do seu app localmente  
4) carregar a imagem no kind  
5) aplicar os manifests `k8s/` (Deployment + Service)  
6) acessar via `port-forward`

> **Contexto:** você já instalou `kind v0.31.0` e `kubectl v1.35.2` com sucesso ✅

---

## 0) Pré-requisitos

### Docker funcionando
```bash
docker version
docker ps
```

Se o `docker ps` só funcionar com `sudo`, adicione seu usuário ao grupo docker e **relogue**:
```bash
sudo usermod -aG docker "$USER"
# faça logout/login (ou reinicie a sessão)
```

### (Opcional) Checar cgroup (para evitar dor de cabeça)
```bash
stat -fc %T /sys/fs/cgroup
```
Se retornar `cgroup2fs`, está ok.

---

## 1) Instalar o kind (caso precise repetir)

> Você já fez, mas deixo aqui para referência.

```bash
# AMD64 / x86_64
[ "$(uname -m)" = x86_64 ] && curl -Lo ./kind https://kind.sigs.k8s.io/dl/v0.31.0/kind-linux-amd64

# ARM64
[ "$(uname -m)" = aarch64 ] && curl -Lo ./kind https://kind.sigs.k8s.io/dl/v0.31.0/kind-linux-arm64

chmod +x ./kind
sudo mv ./kind /usr/local/bin/kind

kind version
```

---

## 2) Instalar o kubectl (caso precise repetir)

> Você já fez e validou checksum corretamente ✅

```bash
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl.sha256"
echo "$(cat kubectl.sha256)  kubectl" | sha256sum --check

chmod +x kubectl
sudo mv kubectl /usr/local/bin/kubectl

kubectl version --client
```

---

## 3) Criar o cluster kind

Crie um cluster com nome `sec-lab`:
```bash
kind create cluster --name sec-lab
```

Validar contexto e nós:
```bash
kubectl cluster-info --context kind-sec-lab
kubectl get nodes -o wide
```

Ver pods do cluster (coredns etc.):
```bash
kubectl get pods -A
```

---

## 4) Subir seu app no cluster (usando seus manifests `k8s/`)

Entre na pasta do seu projeto (onde estão `Dockerfile` e `k8s/`).

### 4.1 Build da imagem local
```bash
docker build -t sec-lab-app:0.1.0 .
```

### 4.2 Carregar a imagem no kind (importante!)
Sem isso, o pod pode cair em `ImagePullBackOff`.

```bash
kind load docker-image sec-lab-app:0.1.0 --name sec-lab
```

### 4.3 Aplicar manifests
```bash
kubectl apply -f k8s/
```

Acompanhar os pods:
```bash
kubectl get pods -l app=sec-lab-app -w
```

Ver o service:
```bash
kubectl get svc sec-lab-app
```

---

## 5) Acessar o app

Como o Service é `ClusterIP`, acesse via `port-forward`:

```bash
kubectl port-forward svc/sec-lab-app 8080:80
```

Teste:
- http://localhost:8080
- http://localhost:8080/health

---

## 6) Troubleshooting (se der ruim)

### 6.1 Ver status geral
```bash
kind get clusters
kubectl get pods -o wide
kubectl get events --sort-by=.metadata.creationTimestamp | tail -n 30
```

### 6.2 Detalhar o pod e ver logs
```bash
kubectl describe pod -l app=sec-lab-app | sed -n '1,200p'
kubectl logs -l app=sec-lab-app --tail=200
```

### 6.3 Erros comuns e solução rápida

**A) `ImagePullBackOff`**
- Causa: imagem não existe dentro do kind.
- Solução: `kind load docker-image ...` novamente.
```bash
kind load docker-image sec-lab-app:0.1.0 --name sec-lab
kubectl rollout restart deploy/sec-lab-app
```

**B) `CrashLoopBackOff`**
- Causa: app não inicia, porta errada, ou `readOnlyRootFilesystem` sem `/tmp`.
- Solução: olhar logs, conferir se seu Deployment monta `/tmp` via `emptyDir` (como no exemplo).
```bash
kubectl logs -l app=sec-lab-app --tail=200
```

**C) Cluster não cria**
- Causa: Docker/perm, cgroup, ou recursos.
- Solução: conferir Docker e tentar de novo.
```bash
docker ps
kind delete cluster --name sec-lab
kind create cluster --name sec-lab
```

---

## 7) Limpeza (apagar cluster)

```bash
kind delete cluster --name sec-lab
```

---

## 8) (Opcional) Estrutura de projeto esperada

```text
meu-app/
├─ app.py
├─ requirements.txt
├─ Dockerfile
├─ docker-compose.yml
└─ k8s/
   ├─ deployment.yaml
   └─ service.yaml
```

Pronto. Quando quiser, o próximo passo é colocar **Trivy (image/fs/config)** e gerar **SBOM + SARIF** como artefatos.
