# tendcf references and links

These sources accompany the [introduction](tendcf-introduction.md), [architecture guide](tendcf-architecture-guide.md) and [academic paper](tendcf-architecture-paper.md). Bracketed numbers in the academic paper refer to the entries below.

## References

[1] N. Desai, A. Lusk, R. Bradshaw, and R. Evard. *BCFG: A Configuration
Management Tool for Heterogeneous Environments.* IEEE International
Conference on Cluster Computing (CLUSTER '03), pp. 500–503, 2003. [Publisher record](https://doi.org/10.1109/CLUSTR.2003.1253358).

[2] N. Desai, R. Bradshaw, S. Matott, S. Bittner, S. Coghlan, R. Evard,
C. Lueninghoener, T. Leggett, J.-P. Navarro, G. Rackow, C. Stacey, and
T. Stacey. *A Case Study in Configuration Management Tool Deployment.*
19th Large Installation System Administration Conference (LISA '05), pp. 39–46, 2005. [USENIX paper](https://www.usenix.org/legacy/event/lisa05/tech/full_papers/desai/desai.pdf).

[3] N. Desai, R. Bradshaw, J. Hagedorn, and C. Lueninghoener. *Directing
Change Using Bcfg2.* 20th Large Installation System Administration
Conference (LISA '06), pp. 215–220, 2006. [USENIX paper](https://www.usenix.org/legacy/event/lisa06/tech/full_papers/desai/desai.pdf).

[4] N. Desai and C. Lueninghoener. *Configuration Management with Bcfg2.*
Short Topics in System Administration #19, USENIX Association, 2008. [USENIX handbook](https://www.usenix.org/short-topics/configuration-management-bcfg2).

[5] M. Burgess. *Cfengine: a site configuration engine.* USENIX Computing
Systems, 8(3), 1995.

[6] M. Burgess and J. A. Bergstra. *Promise Theory: Principles and
Applications.* 2014. [Promise Theory](https://markburgess.org/promises.html).

[7] A. Couch and Y. Sun. *On the Algebraic Structure of Convergence.*
DSOM 2003.

[8] W. Fu, R. Perera, P. Anderson, and J. Cheney. *µPuppet: A Declarative
Subset of the Puppet Configuration Language.* ECOOP 2017.

[9] A. Banerjee, D. A. Naumann, and S. Rosenberg. *Local Reasoning for Global
Invariants, Part I: Region Logic.* Journal of the ACM, 60(3), Article 18,
2013.

[10] L. Tratt. *Local Reasoning for Global Properties.* tratt.net blog, 30 June
2026. https://tratt.net/laurie/blog/2026/local_reasoning_for_global_properties.html

[11] N. F. Liu, K. Lin, J. Hewitt, A. Paranjape, M. Bevilacqua, F. Petroni,
and P. Liang. *Lost in the Middle: How Language Models Use Long Contexts.*
Transactions of the Association for Computational Linguistics, 2023.
[arXiv:2307.03172](https://arxiv.org/abs/2307.03172).

[12] P. T. J. Kon, J. Liu, Y. Qiu, W. Fan, T. He, L. Lin, H. Zhang, O. M.
Park, G. S. Elengikal, Y. Kang, A. Chen, M. Chowdhury, M. Lee, and X. Wang.
*IaC-Eval: A Code Generation Benchmark for Cloud Infrastructure-as-Code
Programs.* Advances in Neural Information Processing Systems 37 (NeurIPS
2024), Datasets and Benchmarks Track, pp. 134488–134506.

[13] R. Nekrasov, S. Fossati, I. Kumara, D. A. Tamburri, and W.-J. van den
Heuvel. *IaC Generation with LLMs: An Error Taxonomy and A Study on
Configuration Knowledge Injection.* [arXiv:2512.14792](https://arxiv.org/abs/2512.14792), December 2025.

[14] K. Park, T. Zhou, and L. D'Antoni. *Flexible and Efficient
Grammar-Constrained Decoding.* [arXiv:2502.05111](https://arxiv.org/abs/2502.05111), 2025.

[15] R. Wang and L. Zhang. *Documentation Retrieval Improves Planning
Language Generation.* [arXiv:2509.19931](https://arxiv.org/abs/2509.19931), 2025.

[16] Z. R. Tam, C.-K. Wu, Y.-L. Tsai, C.-Y. Lin, H. Lee, and Y.-N. Chen.
*Let Me Speak Freely? A Study on the Impact of Format Restrictions on
Performance of Large Language Models.* [arXiv:2408.02442](https://arxiv.org/abs/2408.02442), 2024.

[17] T. Gloaguen, N. Mündler-Sasahara, M. Müller, V. Raychev, and M. Vechev.
*Evaluating AGENTS.md: Are Repository-Level Context Files Helpful for
Coding Agents?* ETH Zürich, [arXiv:2602.11988](https://arxiv.org/abs/2602.11988), 2026.

[18] NixOS project. Module system compiling to `systemd` unit files
(`nixos/modules/system/boot/systemd.nix`). https://github.com/NixOS/nixpkgs

[19] `nix-darwin` project. Nix module system compiling to `launchd` agents
and macOS `defaults`. https://github.com/nix-darwin/nix-darwin

[20] `cdk8s` project. Typed-language synthesis to Kubernetes YAML.
https://github.com/cdk8s-team/cdk8s

[21] HashiCorp. *CDK for Terraform (cdktf).*
https://github.com/hashicorp/terraform-cdk — deprecated December 10, 2025.

[22] Flux / GitOps Toolkit (Weaveworks; CNCF since 2019). Pull-based,
git-synced deployment with no push and no externally-reachable control
plane. https://github.com/fluxcd/flux2

[23] CFEngine documentation. "Client server communication" (standard
hub-and-spoke deployment) and installation/bootstrap documentation
(self-bootstrap to policy hub). https://docs.cfengine.com

[24] balena. *Offline Updates.* Documentation, “Overview of the process” and “Configuration and Data Recovery.”
https://docs.balena.io/learn/deploy/offline-updates

[25] M. Kleppmann, A. Wiggins, P. van Hardenberg, and M. McGranaghan.
*Local-first software: you own your data, in spite of the cloud.* Onward!
2019.

[26] J. Samuel, N. Mathewson, J. Cappos, and R. Dingledine. *Survivable Key
Compromise in Software Update Systems.* ACM CCS 2010. (The Update Framework.)

[27] E. Dolstra. *The Purely Functional Software Deployment Model.* PhD
thesis, Utrecht University, 2006.

[28] K. G. Srivatsa, S. Mukhopadhyay, G. Katrapati, and M. Shrivastava.
*A Survey of using Large Language Models for Generating Infrastructure as
Code.* [arXiv:2404.00227](https://arxiv.org/abs/2404.00227), 2024.

[29] The defects and contributions of §7, filed as CFE-4715–CFE-4740 in the
CFEngine Jira (https://northerntech.atlassian.net/browse/CFE-4715) and offered
as pull requests against https://github.com/cfengine/core and
https://github.com/NorthernTechHQ/libntech during August 2026. Measurements,
branches, review panels and the corrections our own claims required are in
[`docs/architecture/upstream-register.md`](../architecture/upstream-register.md).

## Reading paths and project documentation

The [implementation reading guide](related-work.md) connects prior work to proposed tendcf checks and links to the full survey.

For a short introduction to configuration management, start with the four-page BCFG paper [1]. For an example of tracing a change across machines, read the six-page Bcfg2 paper [3]. The deployment case study [2] describes what the administrators learned. The Bcfg2 handbook [4] explains extra entries, actions that guard a bundle of changes, and how to build configuration files.

For the systems discussed in the guide, see [Flux](https://fluxcd.io/), the [CFEngine documentation](https://docs.cfengine.com), [Rudder’s ncf generic methods](https://github.com/Normation/rudder/tree/master/policies/lib), [The Update Framework](https://theupdateframework.io/) and its [specification](https://theupdateframework.github.io/specification/latest/), [Termux’s command interface](https://github.com/termux/termux-app/wiki/RUN_COMMAND-Intent), and [Kubernetes admission webhooks](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/).
