"""A two-page catalog for the offline Scrapy example."""

import json
import sys
from pathlib import Path

import scrapy
from scrapy.crawler import CrawlerProcess

catalog = [
    [("Treasure Island", 12), ("Little Women", 15)],
    [("The Time Machine", 10), ("Frankenstein", 14)],
]
for page, books in enumerate(catalog):
    html = "".join(f"<article><h2>{name}</h2><b>${price}</b></article>" for name, price in books)
    if page == 0:
        html += '<a href="1.html">Next</a>'
    Path(f"/tmp/{page}.html").write_text(html)


class Books(scrapy.Spider):
    name = "books"
    start_urls = ["file:///tmp/0.html"]

    def parse(self, response):
        for book in response.css("article"):
            item = {}
            if sys.argv[1] != "Price":
                item["title"] = book.css("h2::text").get()
            if sys.argv[1] != "Title":
                item["price"] = book.css("b::text").get()
            print(json.dumps(item))
        for link in response.css("a"):
            yield response.follow(link)


process = CrawlerProcess({"LOG_LEVEL": "ERROR", "TELNETCONSOLE_ENABLED": False})
process.crawl(Books)
process.start()
