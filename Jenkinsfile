pipeline {
    agent any

    environment {
        IMAGE_NAME = "securedev-app"
        CONTAINER_NAME = "securedev-prod"
    }

    stages {
        stage('Construcción (Build)') {
            steps {
                echo 'Construyendo imagen Docker de SecureDev...'
                sh 'docker build -t ${IMAGE_NAME}:latest .'
            }
        }

        stage('Pruebas (Test)') {
            steps {
                echo 'Ejecutando pruebas unitarias y de seguridad...'
                sh 'docker run --rm ${IMAGE_NAME}:latest python -m pytest'
            }
        }

        stage('Revision de Seguridad SAST') {
            steps {
                echo 'Ejecutando analisis estatico de seguridad con Bandit...'
                sh 'docker run --rm ${IMAGE_NAME}:latest bandit -r app/ || true'
            }
        }

        stage('Despliegue (Deploy)') {
            steps {
                echo 'Desplegando contenedor en entorno de produccion...'
                sh '''
                    docker stop ${CONTAINER_NAME} || true
                    docker rm ${CONTAINER_NAME} || true
                    docker run -d --name ${CONTAINER_NAME} -p 5000:5000 ${IMAGE_NAME}:latest
                '''
            }
        }

        stage('Pruebas DAST (OWASP ZAP)') {
            steps {
                echo 'Ejecutando escaneo dinamico automatizado con OWASP ZAP...'
                sh '''
                    docker run --rm -v "/c/zap_reports:/zap/wrk/:rw" -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
                    -t http://host.docker.internal:5000/?input=test \
                    -r zap_report_mitigado.html || true
                '''
            }
        }
    }
}