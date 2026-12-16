// Copyright (c) Open Enclave SDK contributors.
// Licensed under the MIT License.

GLOBAL_TIMEOUT_MINUTES = 90
library "OpenEnclaveJenkinsLibrary@${params.OECI_LIB_VERSION}"

pipeline {
    agent {
        label globalvars.AGENTS_LABELS['ubuntu-nonsgx']
    }
    parameters {
        string(name: "REPOSITORY_NAME", defaultValue: "openenclave/openenclave", description: "GitHub repository to checkout")
        string(name: "BRANCH_NAME", defaultValue: "master", description: "The branch used to checkout the repository")
        string(name: "LINUX_TAG", description: "[REQUIRED] Specify the Linux Docker image tag to push to the container repository")
        string(name: "WINDOWS_TAG", description: "[REQUIRED] Specify the Windows Docker image tag to push to the container repository")
        string(name: "CONTAINER_REPO", defaultValue: "openenclave.azurecr.io", description: "Docker repository name")
        string(name: "OECI_LIB_VERSION", defaultValue: 'master', description: 'Version of OE Libraries to use')
        booleanParam(name: "PUBLISH_LINUX", defaultValue: true, description: "Publish Linux Docker images?")
        booleanParam(name: "PUBLISH_WINDOWS", defaultValue: true, description: "Publish Windows Docker images?")
        booleanParam(name: "TAG_LATEST", defaultValue: true, description: "Update the latest tag to the currently built DOCKER_TAG")
        booleanParam(name: "PUBLISH_VERSION_FILE", defaultValue: true, description: "Publish versioning information?")
        booleanParam(name: "PUBLISH_AZL3_SDK_PREVIEW", defaultValue: false, description: "Publish the Azure Linux 3 SDK integration preview image with OpenSSL 3.5?")
    }
    environment {
        OECITEAM_BRANCH = "oeciteam/publish-docker"
    }
    stages {
        stage('Push to container repo') {
            parallel {
                stage('Linux containers') {
                    when {
                        expression { return params.PUBLISH_LINUX }
                    }
                    stages {
                        stage('Pull images') {
                            steps {
                                script {
                                    sh """
                                        docker pull ${params.CONTAINER_REPO}/openenclave-base-ubuntu-20.04:${params.LINUX_TAG}
                                        docker pull ${params.CONTAINER_REPO}/oetools-20.04:${params.LINUX_TAG}
                                        docker pull ${params.CONTAINER_REPO}/openenclave-base-ubuntu-22.04:${params.LINUX_TAG}
                                        docker pull ${params.CONTAINER_REPO}/oetools-22.04:${params.LINUX_TAG}
                                        docker pull ${params.CONTAINER_REPO}/oetools-azl3:${params.LINUX_TAG}
                                    """
                                    if (params.PUBLISH_AZL3_SDK_PREVIEW) {
                                        sh "docker pull ${params.CONTAINER_REPO}/openenclave-azl3-openssl35:${params.LINUX_TAG}"
                                        if (params.PUBLISH_VERSION_FILE) {
                                            // Capture metadata before Docker cleanup and the documentation checkout.
                                            env.AZL3_PREVIEW_VERSIONS = sh(returnStdout: true, script: '''
                                                docker run --rm -i --entrypoint /bin/sh \
                                                    "$CONTAINER_REPO/openenclave-azl3-openssl35:$LINUX_TAG" -s \
                                                    < .jenkins/infrastructure/docker/azl3-preview-versions.sh
                                            ''').trim()
                                        }
                                    }
                                }
                            }
                        }
                        stage('Push latest to container repo') {
                            when {
                                expression { return params.TAG_LATEST }
                            }
                            steps {
                                script {
                                    common.installAzureCLI()
                                    sh """
                                        az login --identity
                                        az acr login --name ${params.CONTAINER_REPO}
                                        docker tag ${params.CONTAINER_REPO}/openenclave-base-ubuntu-20.04:${params.LINUX_TAG} ${params.CONTAINER_REPO}/openenclave-base-ubuntu-20.04:latest
                                        docker tag ${params.CONTAINER_REPO}/oetools-20.04:${params.LINUX_TAG} ${params.CONTAINER_REPO}/oetools-20.04:latest
                                        docker push ${params.CONTAINER_REPO}/openenclave-base-ubuntu-20.04:latest
                                        docker push ${params.CONTAINER_REPO}/oetools-20.04:latest

                                        docker tag ${params.CONTAINER_REPO}/openenclave-base-ubuntu-22.04:${params.LINUX_TAG} ${params.CONTAINER_REPO}/openenclave-base-ubuntu-22.04:latest
                                        docker tag ${params.CONTAINER_REPO}/oetools-22.04:${params.LINUX_TAG} ${params.CONTAINER_REPO}/oetools-22.04:latest
                                        docker push ${params.CONTAINER_REPO}/openenclave-base-ubuntu-22.04:latest
                                        docker push ${params.CONTAINER_REPO}/oetools-22.04:latest

                                        docker tag ${params.CONTAINER_REPO}/oetools-azl3:${params.LINUX_TAG} ${params.CONTAINER_REPO}/oetools-azl3:latest
                                        docker push ${params.CONTAINER_REPO}/oetools-azl3:latest
                                """
                                    if (params.PUBLISH_AZL3_SDK_PREVIEW) {
                                        sh """
                                            docker tag ${params.CONTAINER_REPO}/openenclave-azl3-openssl35:${params.LINUX_TAG} ${params.CONTAINER_REPO}/openenclave-azl3-openssl35:latest
                                            docker push ${params.CONTAINER_REPO}/openenclave-azl3-openssl35:latest
                                        """
                                    }
                                }
                            }
                            post {
                                always {
                                    script {
                                        helpers.dockerCleanup(params.CONTAINER_REPO)
                                    }
                                }
                            }
                        }
                    }
                }
                stage('Windows containers') {
                    when {
                        beforeAgent true
                        expression { return params.PUBLISH_WINDOWS }
                    }
                    agent {
                        label globalvars.AGENTS_LABELS['ws2022-nonsgx']
                    }
                    stages {
                        stage('Pull images') {
                            steps {
                                script {
                                    powershell """
                                        docker pull ${params.CONTAINER_REPO}/oetools-ws2022:${params.WINDOWS_TAG}
                                    """
                                }
                            }
                        }
                        stage('Push latest to container repo') {
                            when {
                                expression { return params.TAG_LATEST }
                            }
                            steps {
                                script {
                                    common.installAzureCLI()
                                    powershell """
                                        az login --identity
                                        az acr login --name ${params.CONTAINER_REPO}
                                        docker tag ${params.CONTAINER_REPO}/oetools-ws2022:${params.WINDOWS_TAG} ${params.CONTAINER_REPO}/oetools-ws2022:latest
                                        docker push ${params.CONTAINER_REPO}/oetools-ws2022:latest
                                    """
                                }
                            }
                            post {
                                always {
                                    script {
                                        helpers.dockerCleanup(params.CONTAINER_REPO)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        stage('Publish version file') {
            when {
                anyOf {
                    expression { return params.PUBLISH_LINUX }
                    expression { return params.PUBLISH_WINDOWS }
                }
                expression { return params.PUBLISH_VERSION_FILE }
            }
            stages {   
                stage('Init') {
                    steps {
                        checkout([$class: 'GitSCM',
                            branches: [[name: 'master']],
                            extensions: [
                                [
                                    $class: 'PruneStaleBranch',
                                    $class: 'SubmoduleOption',
                                    disableSubmodules: true,
                                    recursiveSubmodules: false,
                                    trackingSubmodules: false
                                ]
                            ], 
                            userRemoteConfigs: [[url: "https://github.com/openenclave/openenclave"]]])
                        sh """#!/bin/bash
                            if git fetch origin ${OECITEAM_BRANCH}; then
                                git checkout ${OECITEAM_BRANCH} --force
                            else
                                git fetch origin master
                                git checkout -b ${OECITEAM_BRANCH} --track remotes/origin/master --force
                            fi
                        """
                        script {
                            OE_VERSION = helpers.getLatestOpenEnclaveRelease()
                        }
                    }
                }
                stage('Add details') {
                    steps {
                        script {
                            // Compose the new DOCKER_IMAGES.md file in 3 sections:
                            // 1. "Current versions" header (first 3 lines)
                            // 2. New images
                            // 3. "Previous versions" header
                            // 4. Current images -> Previous images
                            // 5. Previous images

                            // Add "Current versions" header
                            sh """
                                head -n 3 DOCKER_IMAGES.md > DOCKER_IMAGES_new.md
                            """
                            // Add new images
                            if (params.PUBLISH_WINDOWS) {
                                sh """
                                    echo "| Windows Server 2022 | ${params.CONTAINER_REPO}/oetools-ws2022:${params.WINDOWS_TAG} | ${OE_VERSION} | None | None |" >> DOCKER_IMAGES_new.md
                                """
                            }
                            if (params.PUBLISH_LINUX) {
                                // The PSW and DCAP versions between full, base, and Ubuntu versions should always be the same
                                // But we do this as a quick and easy check to ensure all versions are consistent
                                // Ubuntu 22.04
                                BASE_2204_PSW  = helpers.dockerGetAptPackageVersion("${params.CONTAINER_REPO}/openenclave-base-ubuntu-22.04:${params.LINUX_TAG}", "libsgx-enclave-common")
                                BASE_2204_DCAP = helpers.dockerGetAptPackageVersion("${params.CONTAINER_REPO}/openenclave-base-ubuntu-22.04:${params.LINUX_TAG}", "libsgx-ae-id-enclave")
                                FULL_2204_PSW  = helpers.dockerGetAptPackageVersion("${params.CONTAINER_REPO}/oetools-22.04:${params.LINUX_TAG}", "libsgx-enclave-common")
                                FULL_2204_DCAP = helpers.dockerGetAptPackageVersion("${params.CONTAINER_REPO}/oetools-22.04:${params.LINUX_TAG}", "libsgx-ae-id-enclave")
                                // Ubuntu 20.04
                                BASE_2004_PSW  = helpers.dockerGetAptPackageVersion("${params.CONTAINER_REPO}/openenclave-base-ubuntu-20.04:${params.LINUX_TAG}", "libsgx-enclave-common")
                                BASE_2004_DCAP = helpers.dockerGetAptPackageVersion("${params.CONTAINER_REPO}/openenclave-base-ubuntu-20.04:${params.LINUX_TAG}", "libsgx-ae-id-enclave")
                                FULL_2004_PSW  = helpers.dockerGetAptPackageVersion("${params.CONTAINER_REPO}/oetools-20.04:${params.LINUX_TAG}", "libsgx-enclave-common")
                                FULL_2004_DCAP = helpers.dockerGetAptPackageVersion("${params.CONTAINER_REPO}/oetools-20.04:${params.LINUX_TAG}", "libsgx-ae-id-enclave")

                                sh """
                                    echo "| Azure Linux 3 Simulation | ${params.CONTAINER_REPO}/oetools-azl3:${params.LINUX_TAG} | ${OE_VERSION} | None | None |" >> DOCKER_IMAGES_new.md
                                    echo "| Base Ubuntu 22.04 | ${params.CONTAINER_REPO}/openenclave-base-ubuntu-22.04:${params.LINUX_TAG} | ${OE_VERSION} | ${BASE_2204_PSW} | ${BASE_2204_DCAP} |" >> DOCKER_IMAGES_new.md
                                    echo "| Full Ubuntu 22.04 | ${params.CONTAINER_REPO}/oetools-22.04:${params.LINUX_TAG} | ${OE_VERSION} | ${FULL_2204_PSW} | ${FULL_2204_DCAP} |" >> DOCKER_IMAGES_new.md
                                    echo "| Base Ubuntu 20.04 | ${params.CONTAINER_REPO}/openenclave-base-ubuntu-20.04:${params.LINUX_TAG} | ${OE_VERSION} | ${BASE_2004_PSW} | ${BASE_2004_DCAP} |" >> DOCKER_IMAGES_new.md
                                    echo "| Full Ubuntu 20.04 | ${params.CONTAINER_REPO}/oetools-20.04:${params.LINUX_TAG} | ${OE_VERSION} | ${FULL_2004_PSW} | ${FULL_2004_DCAP} |" >> DOCKER_IMAGES_new.md
                                """
                                if (params.PUBLISH_AZL3_SDK_PREVIEW) {
                                    sh """
                                        echo "| Azure Linux 3 SDK Integration Preview (OpenSSL 3.5) | ${params.CONTAINER_REPO}/openenclave-azl3-openssl35:${params.LINUX_TAG} | ${OE_VERSION} | \$AZL3_PREVIEW_VERSIONS |" >> DOCKER_IMAGES_new.md
                                    """
                                }
                            }
                        }
                        // Add "Previous versions" header, current images, and previous images
                        sh """
                            # Find the line number of the "Previous versions" header
                            line_prev_ver=\$(awk '/^# Previous versions\$/ {print FNR}' DOCKER_IMAGES.md)
                            tail +\$((line_prev_ver - 1)) DOCKER_IMAGES.md | head -n 4 >> DOCKER_IMAGES_new.md
                            head -n \$((line_prev_ver - 2 )) DOCKER_IMAGES.md | tail +4 >> DOCKER_IMAGES_new.md
                            tail -n +\$((line_prev_ver + 3)) DOCKER_IMAGES.md >> DOCKER_IMAGES_new.md
                            mv DOCKER_IMAGES_new.md DOCKER_IMAGES.md
                        """
                    }
                }
                stage('Commit and push') {
                    steps {
                        withCredentials([sshUserPrivateKey(credentialsId: 'github-oeciteam-ssh',
                                                        keyFileVariable: 'GIT_SSH_KEY',
                                                        usernameVariable: 'GIT_USERNAME')]) {
                            sh '''
                                git add DOCKER_IMAGES.md
                                git config --global user.email "${GIT_USERNAME}@microsoft.com"
                                git config --global user.name "${GIT_USERNAME}"
                                git commit -sm "Publish Docker Images"

                                if [[ ! -d ~/.ssh ]]; then
                                    mkdir -p ~/.ssh
                                fi
                                ssh-keyscan github.com >> ~/.ssh/known_hosts
                                chmod 600 ~/.ssh/known_hosts

                                GIT_SSH_COMMAND="ssh -i ${GIT_SSH_KEY}" git push --force git@github.com:openenclave/openenclave.git HEAD:${OECITEAM_BRANCH}
                                rm -r ${GIT_SSH_KEY}
                            '''
                        }
                    }
                }
            }
        }
    }
}
