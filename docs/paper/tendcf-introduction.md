# Who decides what runs on a device?

*An introduction to tendcf*

Daniel Joseph Barnhart Clark · November 2026

Suppose you ask a colleague to change which programs start on your Mac. You want to know two things before you agree. Will the change do what your colleague intended? And do you want it on *this* Mac? The first question still matters if an AI assistant wrote the change. The second still belongs to you.

tendcf is a configuration management project built around those two questions. It takes a description of how a group of computers should run and produces a **goal file** for each one. The design gives the owner a chance to review a change before the device adopts its new goal. A phone should also be able to keep working toward its last approved goal when the network goes away.

## A change that should never reach the Mac

Consider Caddy, a program that answers web requests. In tendcf’s public example, a Mac runs Caddy alongside a second program that handles requests for language models. macOS uses a name, called a *label*, to identify each background service. The two services need different labels even if different people maintain them.

Imagine copying Caddy’s settings to describe the second service and forgetting to change the label. Each description looks reasonable on its own. Read them together, though, and both programs claim the same name on the same Mac. An assistant editing only the second description might never see the first.

We tried exactly that edit on a copy of the public example. The tendcf compiler, the program that builds the goal file, stopped. It named both services, pointed to where each service was declared and suggested changing one label or moving one service. It wrote no goal file. The person making the edit had enough information to repair it without sending anything to a device.

That example captures why the project cares about machine authors. Someone making a small edit should be able to find a mistake without reading the whole site’s configuration. The example shows that one diagnostic works. Whether it helps people or assistants make fewer mistakes across many edits is an open question.

## A valid change the owner might still refuse

Now imagine a different proposal. A colleague gives a new web service its own label and asks for it to start automatically. That could be exactly right for a shared office Mac. You might reasonably decline the same change on a laptop you take home. Both descriptions can pass the compiler’s checks.

The review works much like the changes view in a shared document. You can see what a colleague wants to add or remove before accepting the revision. A computer adds one complication. Agreeing to a change and seeing it take effect are two different events. A service can still fail to start.

In tendcf’s design, the device keeps its approved goal file. When a signed release arrives, the device compares the proposed goal with that local copy. The signature identifies a trusted signer. The comparison tells the owner what would change on this particular device. Even a release from a trusted signer can contain a change the owner wants to refuse.

If the owner declines the proposal, the device keeps its previous goal. If the owner accepts, tendcf translates the approved settings into a form that CFEngine can read. CFEngine is the program that checks the computer and carries out the work. If a service should be running, checking its actual state is how we learn whether the change succeeded.

This distinction matters when the device goes offline. In the planned deployment, the phone keeps its goal and a local record of what happened. Once it reconnects, it can share that record with the Mac. Until then, the Mac’s last report can be out of date.

## What we have seen, and what comes next

The compiler example above ran on macOS. With the original inputs, two runs produced exactly the same file. With the conflicting labels, the compiler refused the input. In a separate Linux test, the project exercised a real background service. These tests answer different questions. A goal file can be perfectly consistent and still say something the service manager will never act on.

That gap turned up in development. CFEngine expects settings in a particular part of its input file. A file could contain the intended settings and still have no effect because CFEngine looked somewhere else. Running the engine revealed a mistake that reading the file alone had missed.

There is also working code for approval rules. In one test, an automatic request encountered a standing refusal. The code refused it. The test then supplied a separately signed approval from the example owner for another change, and the code accepted it. The test supplied the decision itself. It tells us how the rules interact. It cannot tell us whether a person understood the choice on a phone.

The first planned deployment brings these pieces together on a Mac server and an Android phone. Can the owner recognize an unwanted change and refuse it? Will the phone keep the old goal while disconnected? Once the devices reconnect, does the record on the Mac agree with what happened on the phone? The project’s one earlier Linux field trial leaves them open.

### Where to read next

For a walk through the design, including who can propose and approve changes, read [How tendcf works](tendcf-architecture-guide.md). For the commands behind the service example, the CFEngine findings and the limits of the evidence, read [the academic paper, especially §§7–8](tendcf-architecture-paper.md). The [shared references and links](tendcf-references.md) include the Bcfg2 papers that informed the design.
