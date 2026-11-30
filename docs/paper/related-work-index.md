# Reading list by implementation question

The [implementation guide](related-work.md) explains the most directly applicable work and links to code. This wider list records why each item was retained. It includes historical papers, preprint and published editions, practitioner articles, and a few technical reports and talks. A topic search across arXiv was supplemented with author bibliographies, conference proceedings and artifact repositories. The search used no date cutoff. It can miss papers whose title or indexing uses different vocabulary.

## Reading by author

| Authors | Start here |
| --- | --- |
| Narayan Desai, Rick Bradshaw and colleagues | [BCFG: A Configuration Management Tool for Heterogeneous Environments](https://raw.githubusercontent.com/Bcfg2/bcfg2/89a040dc58eff3decdaa66676dea8cc5492f8716/doc/papers/2003-12_Bcfg_A_Program_for_Configuration_Management.pdf) · [System Management Methodologies with Bcfg2](https://www.usenix.org/system/files/login/issues/login_feb_2006_0.pdf) · [Directing Change Using Bcfg2](https://www.usenix.org/legacy/event/lisa06/tech/full_papers/desai/desai.pdf) |
| Mark Burgess and collaborators | [Cfengine: A Site Configuration Engine](https://www.usenix.org/legacy/publications/compsystems/1995/sum_burgess.pdf) · [An Approach to Understanding Policy Based on Autonomy and Voluntary Cooperation](https://opendl.ifip-tc6.org/db/conf/dsom/dsom2005/Burgess05.pdf) · [Predictable Configuration Management in a Randomized Scheduling Framework](https://markburgess.org/papers/schedule.pdf) |
| Ludovic Courtès and collaborators | [Building a Secure Software Supply Chain with GNU Guix](https://arxiv.org/abs/2206.14606) · [Source Code Archiving to the Rescue of Reproducible Deployment](https://arxiv.org/abs/2405.15516) · [Code Staging in GNU Guix](https://arxiv.org/abs/1709.00833) |
| Julien Malka, Stefano Zacchiroli, Théo Zimmermann and collaborators | [Reproducibility of Build Environments through Space and Time](https://arxiv.org/abs/2402.00424) · [Does Functional Package Management Enable Reproducible Builds at Scale? Yes](https://arxiv.org/abs/2501.15919) · [Lila: Decentralized Build Reproducibility Monitoring for the Functional Package Management Model](https://arxiv.org/abs/2601.20662) |
| Arjun Guha and collaborators | [Rehearsal: A Configuration Verification Tool for Puppet](https://arxiv.org/abs/1509.05100) · [Tortoise: Interactive System Configuration Repair](https://arxiv.org/abs/1709.05366) |
| Nuno Saavedra, João F. Ferreira, Alexandra Mendes and collaborators | [Polyglot Code Smell Detection for Infrastructure as Code with GLITCH](https://arxiv.org/abs/2308.09458) · [InfraFix: Technology-Agnostic Repair of Infrastructure as Code](https://arxiv.org/abs/2503.17220) · [The Ultimate Configuration Management Tool? Lessons from a Mixed Methods Study of Ansible's Challenges](https://arxiv.org/abs/2504.08678) |
| Akond Rahman, Md Mahadi Hassan and collaborators | [State Reconciliation Defects in Infrastructure as Code](https://akondrahman.github.io/files/papers/fse2024-iac.pdf) · [Large Language Models for IT Automation Tasks: Are We There Yet?](https://arxiv.org/abs/2505.20505) |
| Tianyin Xu, Xinyu Lian, Xudong Sun and collaborators | [Testing Configuration Changes in Context to Prevent Production Failures](https://tianyin.github.io/pub/ctest.pdf) · [Automatic Reliability Testing for Cluster Management Controllers](https://tianyin.github.io/pub/sieve.pdf) · [Large Language Models as Configuration Validators](https://tianyin.github.io/pub/ciri.pdf) |
| Sam Davidson and collaborators | [Multi-IaC-Eval: Benchmarking Cloud Infrastructure as Code Across Multiple Formats](https://arxiv.org/abs/2509.05303) · [TerraFormer: Automated Infrastructure-as-Code with LLMs Fine-Tuned via Policy-Guided Verifier Feedback](https://arxiv.org/abs/2601.08734) |
| Eagon Meng, Daniel Jackson and collaborators | [What You See Is What It Does: A Structural Pattern for Legible Software](https://arxiv.org/abs/2508.14511) · [Making Software Meaningful](https://arxiv.org/abs/2606.11051) |
| Benjamin Mako Hill and Kaylea Champion | [Underproduction: An Approach for Measuring Risk in Open Source Software](https://arxiv.org/pdf/2103.00352) · [Countering underproduction of peer produced goods](https://arxiv.org/abs/2504.21240) |
| Roberto Di Cosmo and collaborators | [Archiving and referencing source code with Software Heritage](https://arxiv.org/abs/2004.00514) · [Making Software FAIR: A machine-assisted workflow for the research software lifecycle](https://arxiv.org/abs/2501.10415) |

## Convergence, ownership and rollout

- [BCFG: A Configuration Management Tool for Heterogeneous Environments](https://raw.githubusercontent.com/Bcfg2/bcfg2/89a040dc58eff3decdaa66676dea8cc5492f8716/doc/papers/2003-12_Bcfg_A_Program_for_Configuration_Management.pdf). Compare the host's observed configuration against the complete specification assembled for it.
- [A Case Study in Configuration Management Tool Deployment](https://www.usenix.org/legacy/event/lisa05/tech/full_papers/desai/desai.pdf). When introducing management, measure the exceptions operators discover as well as the fraction of machines converted.
- [Directing Change Using Bcfg2](https://www.usenix.org/legacy/event/lisa06/tech/full_papers/desai/desai.pdf). Test whether a bundle change triggers precisely the actions intended.
- [Configuration Management with Bcfg2](https://2459d6dc103cb5933875-c0245c5c937c5dedcca3f1764ecc9b2f.ssl.cf2.rackcdn.com/books/19_bcfg2.pdf). Worked examples for unmanaged entries, bundle scope and change guards.
- [System Management Methodologies with Bcfg2](https://www.usenix.org/system/files/login/issues/login_feb_2006_0.pdf). Pages 11–18 of the February 2006 issue show how Argonne changed daily operations; useful model for an operator-facing account.
- [Cfengine: A Site Configuration Engine](https://www.usenix.org/legacy/publications/compsystems/1995/sum_burgess.pdf). Use resource-level convergence to explain what repeated local runs accomplish.
- [A Tiny Overview of CFEngine](https://markburgess.org/papers/tiny_intro.pdf). Use resource-level convergence to explain what repeated local runs accomplish.
- [Cfengine V2.0: A Network Configuration Tool](https://markburgess.org/papers/cfengine_history.pdf). Historical comparison for portability, class-based rules and repeated passes.
- [Recent Developments in Cfengine](https://markburgess.org/papers/UnixNL.pdf). Historical comparison for portability, class-based rules and repeated passes.
- [Computer Immunology](https://www.usenix.org/legacy/events/lisa98/full_papers/burgess/burgess.pdf). Treat drift as a disturbance and record the observed recovery over time.
- [Configurable Immunity for Evolving Human-Computer Systems](https://markburgess.org/papers/immune.pdf). Treat drift as a disturbance and record the observed recovery over time.
- [Evaluating cfengine’s Immunity Model of Site Maintenance](https://markburgess.org/papers/sane2000.pdf). Treat drift as a disturbance and record the observed recovery over time.
- [Automated System Administration with Feedback Regulation](https://markburgess.org/papers/feedback.pdf). Treat drift as a disturbance and record the observed recovery over time.
- [On the theory of system administration](https://arxiv.org/abs/cs/0003075). State model for making operational assumptions explicit before interpreting measurements.
- [Scalability of Peer Configuration Management in Partially Reliable and Ad Hoc Networks](https://markburgess.org/papers/adhoc.pdf). Compare communication topologies and partial availability before assuming that a one-host measurement scales.
- [Scaling Behaviour of Peer Configuration Management in Logically Ad Hoc Networks](https://markburgess.org/papers/longpaper.pdf). Compare communication topologies and partial availability before assuming that a one-host measurement scales.
- [Network Patterns in Cfengine and Scalable Data Aggregation](https://www.usenix.org/legacy/event/lisa07/tech/full_papers/burgess_cfengine/burgess_cfengine.pdf). Compare communication topologies and partial availability before assuming that a one-host measurement scales.
- [Distributed Resource Administration Using cfengine](https://markburgess.org/papers/paper2.pdf). Distributed resource idioms for distinguishing shared data from machine-specific state.
- [Predictable Configuration Management in a Randomized Scheduling Framework](https://markburgess.org/papers/schedule.pdf). Evaluate overlap, delayed work and the effects of task timing separately from eventual state.
- [Adaptive Locks for Frequently Scheduled Tasks With Unpredictable Runtimes](https://www.usenix.org/legacy/publications/library/proceedings/lisa97/full_papers/15.burgess/15.pdf). Evaluate overlap, delayed work and the effects of task timing separately from eventual state.
- [Modeling Next Generation Configuration Management Tools](https://www.usenix.org/legacy/event/lisa06/tech/full_papers/burgess/burgess.pdf). Compare tools by resource model, observation and operational assumptions.
- [A Survey of System Configuration Tools](https://raw.githubusercontent.com/Bcfg2/bcfg2/89a040dc58eff3decdaa66676dea8cc5492f8716/doc/papers/2010-11_A_survey_of_system_configuration_tools.pdf). Compare tools by resource model, observation and operational assumptions.
- [An Approach to Understanding Policy Based on Autonomy and Voluntary Cooperation](https://opendl.ifip-tc6.org/db/conf/dsom/dsom2005/Burgess05.pdf). Separate the party offering a change, the authority to accept it and the local evidence of acceptance.
- [A static theory of promises](https://arxiv.org/pdf/0810.3294). Separate the party offering a change, the authority to accept it and the local evidence of acceptance.
- [Local and Global Trust Based on the Concept of Promises](https://arxiv.org/pdf/0912.4637). Separate the party offering a change, the authority to accept it and the local evidence of acceptance.
- [Promises, Impositions, and other Directionals](https://arxiv.org/pdf/1401.3381). Separate the party offering a change, the authority to accept it and the local evidence of acceptance.
- [Locality, Statefulness, and Causality in Distributed Information Systems (Concerning the Scale Dependence Of System Promises)](https://arxiv.org/pdf/1909.09357). Ask which participant can observe a state transition and what retained history establishes.
- [Information and Causality in Promise Theory](https://arxiv.org/pdf/2004.12661). Ask which participant can observe a state transition and what retained history establishes.
- [Program Promises](https://arxiv.org/pdf/0802.1586). Formal background for composing local obligations; an optional model if a specific ambiguity arises.
- [A process algebra based framework for promise theory](https://arxiv.org/pdf/0707.0744). Formal background for composing local obligations; an optional model if a specific ambiguity arises.
- [Cooperation in Human and Machine Agents: Promise Theory Considerations](https://arxiv.org/abs/2604.10505). Agent cooperation and inference vocabulary; secondary to the earlier policy paper for device consent.
- [Quantitative Promise Theory: Intentionality and Inference in Autonomous Agents](https://arxiv.org/abs/2606.08552). Agent cooperation and inference vocabulary; secondary to the earlier policy paper for device consent.

## Compilation, repair and operator understanding

- [Rehearsal: A Configuration Verification Tool for Puppet](https://arxiv.org/abs/1509.05100). Test independent legal orderings for convergence on the same end state.
- [Tortoise: Interactive System Configuration Repair](https://arxiv.org/abs/1709.05366). Keep multiple plausible manifest repairs visible to the person choosing the scope of a change.
- [GLITCH: Automated Polyglot Security Smell Detection in Infrastructure as Code](https://arxiv.org/abs/2205.14371). Compare rules over a common representation with language-specific examples; the later paper broadens the analysis.
- [Polyglot Code Smell Detection for Infrastructure as Code with GLITCH](https://arxiv.org/abs/2308.09458). Compare rules over a common representation with language-specific examples; the later paper broadens the analysis.
- [InfraFix: Technology-Agnostic Repair of Infrastructure as Code](https://arxiv.org/abs/2503.17220). Retain source locations while translating and test whether a proposed repair preserves the requested result.
- [Static Analysis of Infrastructure as Code: a Survey](https://arxiv.org/abs/2206.10344). Map which classes of IaC mistakes are amenable to static analysis.
- [The Ultimate Configuration Management Tool? Lessons from a Mixed Methods Study of Ansible's Challenges](https://arxiv.org/abs/2504.08678). Use practitioner reports about templating and execution locality when choosing documentation examples.
- [What You See Is What It Does: A Structural Pattern for Legible Software](https://arxiv.org/abs/2508.14511). Try tracing one observed change back to the specific rule that explains it.
- [An HCI View of Configuration Problems](https://arxiv.org/abs/1601.01747). Check how options are named, which combinations are meaningful and what feedback a user gets.
- [Do Not Blame Users for Misconfigurations](https://tianyin.github.io/pub/spex.pdf). Check how options are named, which combinations are meaningful and what feedback a user gets.
- [Hey, You Have Given Me Too Many Knobs! Understanding and Dealing with Over-Designed Configuration in System Software](https://tianyin.github.io/pub/knobs.pdf). Check how options are named, which combinations are meaningful and what feedback a user gets.
- [An Evolutionary Study of Configuration Design and Implementation in Cloud Systems](https://arxiv.org/abs/2102.07052). Compare schema evolution with changes in how real programs consume configuration.
- [Static Detection of Silent Misconfigurations with Deep Interaction Analysis](https://tianyin.github.io/pub/configx.pdf). A syntactically valid parameter can be ignored or depend on another; include both cases in fixtures.
- [Understanding and Discovering Software Configuration Dependencies in Cloud and Datacenter Systems](https://tianyin.github.io/pub/cdep.pdf). A syntactically valid parameter can be ignored or depend on another; include both cases in fixtures.
- [Making Software Meaningful](https://arxiv.org/abs/2606.11051). Give shared terms such as acceptance and application a visible meaning that an operator can check.
- [Beyond Objects](https://arxiv.org/abs/2606.27258). Give shared terms such as acceptance and application a visible meaning that an operator can check.

## Rebuilds, provenance and preserving inputs

- [Functional Package Management with Guix](https://arxiv.org/abs/1305.4584). Identify a complete software environment and preserve the user's ability to select it.
- [Reproducible and User-Controlled Software Environments in HPC with Guix](https://arxiv.org/abs/1506.02822). Identify a complete software environment and preserve the user's ability to select it.
- [Code Staging in GNU Guix](https://arxiv.org/abs/1709.00833). Inspect the boundary between the host language, serialized program and target environment. CUFP item is a slide deck.
- [GNU Guix: Scheme as a Uniform OS Admin and Deployment Interface (slides)](https://guix.gnu.org/guix-cufp-20160924.pdf). Inspect the boundary between the host language, serialized program and target environment. CUFP item is a slide deck.
- [Gestion de paquets sûre et flexible avec GNU Guix](https://people.bordeaux.inria.fr/lcourtes/guix-glmf-201606.pdf). Practical deployment examples and historical environment reconstruction. Guix-HPC item is an activity report.
- [Déploiements reproductibles dans le temps avec GNU Guix](https://hal.science/hal-03418210/document). Practical deployment examples and historical environment reconstruction. Guix-HPC item is an activity report.
- [Reproducing software environments: a prerequisite for reproducible research](https://arxiv.org/abs/2112.04384). Practical deployment examples and historical environment reconstruction. Guix-HPC item is an activity report.
- [Guix-HPC Activity Report 2017–2018](https://hal.science/hal-02056461/file/activity-report-2018.pdf). Practical deployment examples and historical environment reconstruction. Guix-HPC item is an activity report.
- [Reproducibility and Performance: Why Choose?](https://arxiv.org/abs/2203.07953). Record performance settings alongside reproducibility inputs for comparisons across machines.
- [Reliably Reproducing Machine-Checked Proofs with the Coq Platform](https://arxiv.org/abs/2203.09835). Example of coordinating versions and reproducing downstream proof artifacts across platforms.
- [Building a Secure Software Supply Chain with GNU Guix](https://arxiv.org/abs/2206.14606). Model signer changes and an explicit trusted starting point.
- [Source Code Archiving to the Rescue of Reproducible Deployment](https://arxiv.org/abs/2405.15516). Test recovery of the exact upstream archive when the original distribution site disappears.
- [Reproducibility of Build Environments through Space and Time](https://arxiv.org/abs/2402.00424). Attempt old builds and report which inputs are still retrievable.
- [Does Functional Package Management Enable Reproducible Builds at Scale? Yes](https://arxiv.org/abs/2501.15919). Compare independent output bytes and classify the causes of discrepancies.
- [Reproducible Builds: Increasing the Integrity of Software Supply Chains](https://arxiv.org/abs/2104.06020). Compare independent output bytes and classify the causes of discrepancies.
- [Lila: Decentralized Build Reproducibility Monitoring for the Functional Package Management Model](https://arxiv.org/abs/2601.20662). Keep independent builder observations associated with specific outputs.
- [Docker Does Not Guarantee Reproducibility](https://arxiv.org/abs/2601.12811). Compare publication-time reproducibility with rebuilding later under changed dependencies or mutable references.
- [Understanding Build Reproducibility in the F-Droid Ecosystem](https://arxiv.org/abs/2607.01890). Compare publication-time reproducibility with rebuilding later under changed dependencies or mutable references.
- [Bridging the Gap Between Binary and Source Based Package Management in Spack](https://arxiv.org/abs/2509.07728). Distinguish rebuilding from reusing a previously built binary in benchmark records.
- [How to use Software Heritage for archiving and referencing your source code: guidelines and walkthrough](https://arxiv.org/abs/1909.10760). Preserve identifiers for the exact source tree, file or fragment used as evidence.
- [Archiving and referencing source code with Software Heritage](https://arxiv.org/abs/2004.00514). Preserve identifiers for the exact source tree, file or fragment used as evidence.
- [The Software Heritage Filesystem (SwhFS): Integrating Source Code Archival with Development](https://arxiv.org/abs/2102.06390). Preserve identifiers for the exact source tree, file or fragment used as evidence.
- [The Software Heritage Open Science Ecosystem](https://arxiv.org/abs/2310.10295). Preserve identifiers for the exact source tree, file or fragment used as evidence.
- [BOMs Away! Inside the Minds of Stakeholders: A Comprehensive Study of Bills of Materials for Software Systems](https://arxiv.org/abs/2309.12206). Ask what a consumer can infer from an inventory of components and when that inventory was produced.
- [GitBug-Actions: Building Reproducible Bug-Fix Benchmarks with GitHub Actions](https://arxiv.org/abs/2310.15642). Record the executable environment alongside old failure fixtures so they can be rerun.
- [Creating SquashFS Images to Support HPC and AI Datasets](https://arxiv.org/abs/2610.20578). Adjacent HPC example for measuring the cost of distributing many small files as an image.
- [Making Software FAIR: A machine-assisted workflow for the research software lifecycle](https://arxiv.org/abs/2501.10415). Attach software identifiers, contributor credit and version metadata to released evidence.
- [NICE: A Framework for Declarative and Machine-Checkable Vulnerability Reproduction](https://arxiv.org/abs/2606.00625). Related work on the longevity of Nix-defined environments; the artifact targets security research outside the state-1 evaluation.
- [Rust Coreutils: Rebuilding Unix Foundations in a Modern Language](https://arxiv.org/abs/2608.07135). A practical example of using existing Unix behavior to evaluate a replacement implementation.

## Configuration tests and recovery

- [State Reconciliation Defects in Infrastructure as Code](https://akondrahman.github.io/files/papers/fse2024-iac.pdf). Derive cases for wrong or missing inventory and compare agent observations with an independent state check.
- [Automatic Reliability Testing for Cluster Management Controllers](https://tianyin.github.io/pub/sieve.pdf). Compare recovery after stale observations and state the conditions required for eventual progress.
- [Anvil: Verifying Liveness of Cluster Management Controllers](https://tianyin.github.io/pub/anvil.pdf). Compare recovery after stale observations and state the conditions required for eventual progress.
- [Certifying a File System Using Crash Hoare Logic: Correctness in the Presence of Crashes](https://people.csail.mit.edu/nickolai/papers/chajed-fscq-cacm.pdf). Give interrupted execution and recovery their own expected outcomes.
- [Testing Configuration Changes in Context to Prevent Production Failures](https://tianyin.github.io/pub/ctest.pdf). Exercise the component that consumes a changed parameter with that parameter's actual value.
- [Configuration Testing: Testing Configuration Values as Code and with Code](https://arxiv.org/abs/1905.12195). Exercise the component that consumes a changed parameter with that parameter's actual value.
- [Ctest4J: A Practical Configuration Testing Framework for Java](https://tianyin.github.io/pub/ctest4j.pdf). Exercise the component that consumes a changed parameter with that parameter's actual value.
- [Test-Case Prioritization for Configuration Testing](https://tianyin.github.io/pub/ctest-prio.pdf). Select relevant tests by associating a changed option with the tests that consume it.
- [Early Detection of Configuration Errors to Reduce Failure Damage](https://tianyin.github.io/pub/pcheck.pdf). Detect invalid assumptions early using program context and environmental relationships.
- [EnCore: Exploiting System Environment and Correlation Information for Misconfiguration Detection](https://tianyin.github.io/pub/encore.pdf). Detect invalid assumptions early using program context and environmental relationships.
- [Fidelity of Cloud Emulators: The Imitation Game of Testing Cloud-based Software](https://tianyin.github.io/pub/cloudtest.pdf). Record which emulator behavior has been checked on a real system.
- [Testing Access-Control Configuration Changes for Web Applications](https://arxiv.org/abs/2505.12770). Include allowed and denied access when comparing two revisions of a policy.
- [Specula: Scaling formal specifications for autonomous model checking of system code](https://arxiv.org/abs/2607.25333). Track where a formal model and the implementation diverge before claiming coverage.
- [Mining Container Image Repositories for Software Configuration and Beyond](https://arxiv.org/abs/1802.03558). Mine shipped environments for realistic configuration fixtures, accounting for sampling bias.
- [Set the Configuration for the Heart of the OS: On the Practicality of Operating System Kernel Debloating](https://tianyin.github.io/pub/cozart.pdf). Adjacent example of measuring completeness and stability after removing optional capabilities.
- [Forensic Analysis of Configuration-based Attacks](https://tianyin.github.io/pub/dossier.pdf). Background on what configuration audit records can establish after an incident.
- [ConfFuzz: Parameter-Aware Greybox Fuzzing for Configurable Cloud Systems](https://tianyin.github.io/pub/conffuzz.pdf). Compare coverage and repeatability when selecting changed-configuration tests.
- [Systems Approaches to Tackling Configuration Errors: A Survey](https://tianyin.github.io/pub/csur.pdf). Survey for classifying prevention, detection, diagnosis and recovery.

## Empirical defect data and testing practice

- [Where Are The Gaps? A Systematic Mapping Study of Infrastructure as Code Research](https://arxiv.org/abs/1807.04872). Overlapping survey editions covering research methods and gaps in IaC.
- [A Systematic Mapping Study of Infrastructure as Code Research](https://akondrahman.github.io/files/papers/ist18_iac_sms.pdf). Overlapping survey editions covering research methods and gaps in IaC.
- [Bugs in Infrastructure as Code](https://arxiv.org/abs/1809.07937). Compare defect categories before deciding that compiler negative cases represent operational errors.
- [Gang of Eight: A Defect Taxonomy for Infrastructure as Code Scripts](https://akondrahman.github.io/files/papers/icse20_acid.pdf). Compare defect categories before deciding that compiler negative cases represent operational errors.
- [Source Code Properties of Defective Infrastructure as Code Scripts](https://arxiv.org/abs/1810.09605). Use change history and file operations to stratify fixtures; code metrics alone do not establish a cause.
- [Characterizing Defective Configuration Scripts Used For Continuous Deployment](https://akondrahman.github.io/files/papers/icst2018_tm.pdf). Use change history and file operations to stratify fixtures; code metrics alone do not establish a cause.
- [Characteristics of Defective Infrastructure as Code Scripts in DevOps](https://akondrahman.github.io/files/papers/icse18_ds.pdf). Use change history and file operations to stratify fixtures; code metrics alone do not establish a cause.
- [Defect Prediction Metrics for Infrastructure as Code Scripts in DevOps](https://akondrahman.github.io/files/papers/icse18_poster.pdf). Use change history and file operations to stratify fixtures; code metrics alone do not establish a cause.
- [The 'as Code' Activities: Development Anti-patterns for Infrastructure as Code](https://arxiv.org/abs/2006.00177). Review development practices associated with defective configuration changes.
- [Security Smells in Ansible and Chef Scripts: A Replication Study](https://arxiv.org/abs/1907.07159). Defensive lint baselines; account for false positives and differences between supported languages.
- [The Seven Sins: Security Smells in Infrastructure as Code Scripts](https://akondrahman.github.io/files/papers/icse19_slic.pdf). Defensive lint baselines; account for false positives and differences between supported languages.
- [A Different Kind of Smell: Security Smells in Infrastructure as Code Scripts](https://akondrahman.github.io/files/papers/slic-sp2021.pdf). Defensive lint baselines; account for false positives and differences between supported languages.
- [Characterizing Co-located Insecure Coding Patterns in Infrastructure as Code Scripts](https://akondrahman.github.io/files/papers/colocation-hcse2020.pdf). Defensive lint baselines; account for false positives and differences between supported languages.
- [Detecting and Characterizing Propagation of Security Weaknesses in Puppet-based Infrastructure Management](https://arxiv.org/abs/2208.01242). Study how one declaration affects other resources when deciding what to include in a change preview.
- [An Empirical Study of Task Infections in Ansible Scripts](https://akondrahman.github.io/files/papers/emse2024-tidal.pdf). Study how one declaration affects other resources when deciding what to include in a change preview.
- [Shhh!: 12 Practices for Secret Management in Infrastructure as Code](https://akondrahman.github.io/files/papers/secdev2021.pdf). Compare secret-reference practices with what a sanitized trace may safely retain.
- [Testing Practices for Infrastructure as Code](https://akondrahman.github.io/files/papers/langeti2020.pdf). Compare practitioner testing methods with their ability to detect repeat-run or environment-dependent failures.
- [As Code Testing: Characterizing Test Quality in Open Source Ansible Development](https://akondrahman.github.io/files/papers/icst2022-tama.pdf). Compare practitioner testing methods with their ability to detect repeat-run or environment-dependent failures.
- [Practitioner Perceptions of Ansible Test Smells](https://akondrahman.github.io/files/papers/fist2023-survey.pdf). Compare practitioner testing methods with their ability to detect repeat-run or environment-dependent failures.
- [Evaluating the Quality of Open Source Ansible Playbooks: An Executability Perspective](https://akondrahman.github.io/files/papers/se4dq24.pdf). Record whether a collected real-world playbook even runs in the evaluation environment.
- [Quality Assurance for Infrastructure Orchestrators: Emerging Results from Ansible](https://akondrahman.github.io/files/papers/fist2023-compiler.pdf). Consider orchestrator defects and script quality separately when diagnosing a failure.
- [Lessons from Research to Practice on Writing Better Quality Puppet Scripts](https://akondrahman.github.io/files/papers/saner2022.pdf). Consider orchestrator defects and script quality separately when diagnosing a failure.
- [Anti-patterns in Infrastructure as Code](https://akondrahman.github.io/files/papers/icst18_ds.pdf). Related doctoral work on correlations between IaC practices and defects. The symposium paper and dissertation are different documents.
- [Anti-patterns in Infrastructure as Code](https://repository.lib.ncsu.edu/handle/1840.20/36715). Related doctoral work on correlations between IaC practices and defects. The symposium paper and dissertation are different documents. The dissertation entry was screened from the author’s summary.
- [Configuration Defects in Kubernetes](https://arxiv.org/abs/2512.05062). Kubernetes comparison set for template and deployment defects; target-specific rules need separate validation.
- [Security Misconfigurations in Open Source Kubernetes Manifests: An Empirical Study](https://akondrahman.github.io/files/papers/tosem-k8s.pdf). Kubernetes comparison set for template and deployment defects; target-specific rules need separate validation.
- [‘Under-reported’ Security Defects in Kubernetes Manifests](https://akondrahman.github.io/files/papers/k8s-encycris2021.pdf). Kubernetes comparison set for template and deployment defects; target-specific rules need separate validation.
- [XI Commandments of Kubernetes Security: A Systematization of Knowledge Related to Kubernetes Security Practices](https://arxiv.org/pdf/2006.15275.pdf). Adjacent policy and tool comparisons; record assumptions before transferring checks to a device.
- [On Prescription or Off Prescription?: An Empirical Study of Community-prescribed Security Configurations for Kubernetes](https://akondrahman.github.io/files/papers/icse25-k8s.pdf). Adjacent policy and tool comparisons; record assumptions before transferring checks to a device.
- [Dynamic Application Security Testing for Kubernetes Deployment: An Experience Report from Industry](https://akondrahman.github.io/files/papers/fse25.pdf). Adjacent policy and tool comparisons; record assumptions before transferring checks to a device.
- [Does Generative AI Generate Smells Related to Container Orchestration?: An Exploratory Study with Kubernetes Manifests](https://akondrahman.github.io/files/papers/k8s-msr2024.pdf). Count warning types for generated manifests in addition to whether a parser accepts them.
- [Authorship of Minor Contributors in Kubernetes Configuration Scripts: An Exploratory Study](https://akondrahman.github.io/files/papers/cause25.pdf). Contributor-history context for the maintainability of configurations.
- [Can We use Authentic Learning to Educate Students About Secure Infrastructure as Code Development?](https://akondrahman.github.io/files/papers/iticse2022.pdf). Educational studies for designing operator exercises; participant feedback and observed task outcomes answer different questions.
- [Authentic Learning Exercise for Kubernetes Misconfigurations: An Experience Report of Student Perceptions](https://akondrahman.github.io/files/papers/cseet25.pdf). Educational studies for designing operator exercises; participant feedback and observed task outcomes answer different questions.
- [WIP: Educating Students on Kubernetes-Related Policy Violations: Can We Use Static Application Security Testing?](https://akondrahman.github.io/files/papers/fie26.pdf). Educational studies for designing operator exercises; participant feedback and observed task outcomes answer different questions.

## AI-assisted changes and project stewardship

- [Large Language Models for IT Automation Tasks: Are We There Yet?](https://arxiv.org/abs/2505.20505). Score both reaching the desired state and reapplying the same change.
- [Multi-IaC-Eval: Benchmarking Cloud Infrastructure as Code Across Multiple Formats](https://arxiv.org/abs/2509.05303). Use before/request/expected-after triples for changes to existing infrastructure.
- [TerraFormer: Automated Infrastructure-as-Code with LLMs Fine-Tuned via Policy-Guided Verifier Feedback](https://arxiv.org/abs/2601.08734). Score syntax, deployability and policy compliance separately.
- [Vibenix: Agentic Software Packaging and Maintenance with Nix](https://arxiv.org/abs/2610.24712). Compare bounded Nix packaging repairs with independent checks on the resulting package.
- [Configuration Validation with Large Language Models](https://arxiv.org/abs/2310.09690). Preprint and published Ciri study. Track false alarms, misses and disagreements on valid and invalid configurations.
- [Large Language Models as Configuration Validators](https://tianyin.github.io/pub/ciri.pdf). Preprint and published Ciri study. Track false alarms, misses and disagreements on valid and invalid configurations.
- [LLM-Supported Natural Language to Bash Translation](https://arxiv.org/abs/2502.06858). Compare behavior rather than spelling when evaluating generated shell commands.
- [Octopus Protocol: One-Shot Hardware Discovery and Control for AI Agents via Infrastructure-as-Prompts](https://arxiv.org/abs/2605.09055). Adjacent example of keeping discovery observations and claimed hardware capabilities distinct.
- [A Survey of using Large Language Models for Generating Infrastructure as Code](https://arxiv.org/abs/2404.00227). Background survey already cited in the academic paper; a starting point for comparing evaluation styles across tools.
- [Underproduction: An Approach for Measuring Risk in Open Source Software](https://arxiv.org/pdf/2103.00352). Compare downstream reliance on a component with available maintenance effort when choosing dependencies.
- [Countering underproduction of peer produced goods](https://arxiv.org/abs/2504.21240). Compare downstream reliance on a component with available maintenance effort when choosing dependencies.
- [10 quick tips for making your software outlive your job](https://arxiv.org/abs/2505.06484). Use team ownership, handoff and continuity as considerations for infrastructure intended to outlive its first maintainer.
- [MIT Lincoln Laboratory: A Case Study on Improving Software Support for Research Projects](https://arxiv.org/abs/2512.01649). Use team ownership, handoff and continuity as considerations for infrastructure intended to outlive its first maintainer.
- [A Declarative System for Optimizing AI Workloads](https://arxiv.org/abs/2405.14696). Separate declarative intent from choice of model and execution plan when comparing authoring assistants.
- [Reclaiming Software Engineering as the Enabling Technology for the Digital Age](https://arxiv.org/abs/2601.14861). Background on framing research software as an engineering contribution; limited implementation detail.
- [Legal Responsibilities Using Autonomous Agents For Artificial Intelligence](https://arxiv.org/abs/2608.08022). Conceptual account of responsibility among agents; usable as background on attributing decisions.
