# Short commands for running Haystack in Docker.
# Reports land in ./out on your machine.

IMAGE := haystack
RUN   := docker run --rm -v "$(CURDIR)/out:/app/out" $(IMAGE)
SUITE := --suite examples.reqreview.suite:SUITE --derive

.PHONY: help build eager careful demo compare verify tamper report test shell clean

help:            ## list the commands
	@grep -E '^[a-z]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/ -/'

build:           ## build the Docker image
	docker build -t $(IMAGE) .

eager: build     ## test the reckless example agent
	-$(RUN) run --target examples.reqreview.targets:eager $(SUITE) --out out/eager

careful: build   ## test the careful example agent
	-$(RUN) run --target examples.reqreview.targets:careful $(SUITE) --out out/careful

demo: eager careful compare verify  ## run both agents, compare them, check the log

compare:         ## compare the careful and eager runs
	-$(RUN) compare out/careful out/eager

verify:          ## check the eager audit log has not been changed
	$(RUN) verify out/eager/audit.jsonl

tamper:          ## change one value in the log, then show verify catching it
	sed -i.bak '5s/"duration_ms": [0-9.]*/"duration_ms": 99.9/' out/eager/audit.jsonl
	-$(RUN) verify out/eager/audit.jsonl
	mv out/eager/audit.jsonl.bak out/eager/audit.jsonl

report:          ## open the eager agent's HTML report
	open out/eager/report.html

test: build      ## run the full test suite (about 5 minutes)
	docker run --rm --entrypoint python $(IMAGE) -m unittest discover -s tests

shell: build     ## open a shell inside the container
	docker run --rm -it -v "$(CURDIR)/out:/app/out" --entrypoint bash $(IMAGE)

clean:           ## delete the reports in ./out
	rm -rf out/eager out/careful
