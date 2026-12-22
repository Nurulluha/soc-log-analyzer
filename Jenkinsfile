pipeline {
    agent any

    options {
        timestamps()
        timeout(time: 10, unit: 'MINUTES')
    }

    environment {
        TEST_IMAGE    = "soc-log-analyzer:test-${env.BUILD_NUMBER}"
        RUNTIME_IMAGE = "soc-log-analyzer:ci-${env.BUILD_NUMBER}"
    }

    stages {
        stage('Test') {
            steps {
                sh 'docker build --target test -t "$TEST_IMAGE" .'
                sh 'docker run --rm "$TEST_IMAGE"'
            }
        }

        stage('Build Runtime') {
            steps {
                sh 'docker build --target runtime -t "$RUNTIME_IMAGE" .'
            }
        }

        stage('Verify Hardening & CLI') {
            steps {
                sh '''
                    UID_VAL=$(docker run --rm --entrypoint id "$RUNTIME_IMAGE" -u)
                    echo "Runtime UID: $UID_VAL"
                    test "$UID_VAL" -ne 0

                    if docker run --rm --entrypoint python "$RUNTIME_IMAGE" -m pip --version >/dev/null 2>&1; then
                        echo "ERROR: pip should not be present in the runtime image"
                        exit 1
                    fi

                    OUTPUT=$(docker run --rm "$RUNTIME_IMAGE")
                    echo "$OUTPUT"
                    echo "$OUTPUT" | grep -q "SSH_BRUTE_FORCE"
                    echo "$OUTPUT" | grep -q "POST_BRUTE_FORCE_SUCCESS"
                    echo "$OUTPUT" | grep -q "SSH_PASSWORD_SPRAYING"
                '''
            }
        }

        stage('Security Scan (Trivy)') {
            steps {
                sh '''
                    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
                        aquasec/trivy:0.77.0 image \
                        --exit-code 1 \
                        --ignore-unfixed \
                        --pkg-types os,library \
                        --severity CRITICAL,HIGH \
                        "$RUNTIME_IMAGE"
                '''
            }
        }
    }

    post {
        success {
            echo 'SOC Log Analyzer pipeline passed all tests and security checks.'
        }
        failure {
            echo 'Pipeline failed — inspect the failing stage logs above.'
        }
        always {
            sh 'docker image rm -f "$TEST_IMAGE" "$RUNTIME_IMAGE" >/dev/null 2>&1 || true'
        }
    }
}
